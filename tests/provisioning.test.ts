import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { migrate } from './database.js';
import assert from 'node:assert/strict';
import { createDeploymentCredentials, seal, unseal } from '../scripts/lib/credentials.js';
import { createPlans } from '../scripts/lib/plans.js';
import { verifyTls13Only } from '../scripts/lib/verify.js';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { providerTargets, runProviders, planCounts } from '../scripts/lib/deploy.js';
import { credentialBackup, database, enableMtls, ensureFapiTls, selectZone, seedDatabase, type Api } from '../scripts/lib/cloudflare.js';

const zone = { id: 'zone', name: 'example.org', account: { id: 'account' } };

test('zone selection refuses to modify ambiguous accounts', async () => {
  await assert.rejects(selectZone((async () => [zone, zone]) as Api));
  await assert.rejects(selectZone((async () => []) as Api));
  assert.deepEqual(await selectZone((async () => [zone]) as Api), zone);
});

test('D1 creation, lookup, read-only mode and repeated mTLS provisioning', async () => {
  const dbs: { uuid: string; name: string }[] = [];
  let hosts = ['existing.example.org'];
  const changes: string[] = [];
  const api = (async (path: string, method: string = 'GET', body?: { hostnames: string[]; name: string }) => {
    if (method !== 'GET') changes.push(method + ' ' + path);
    if (path.includes('/d1/database')) {
      if (method === 'GET') return dbs;
      dbs.push({ uuid: 'database', name: body!.name });
      return dbs[0];
    }
    if (method === 'PUT') hosts = body!.hostnames;
    return { hostnames: hosts };
  }) as Api;
  await assert.rejects(database(api, zone, 'test', true));
  for (let i = 0; i < 2; i++) {
    assert.equal(await database(api, zone, 'test', false), 'database');
    await enableMtls(api, zone, ['mtls.example.org']);
  }
  assert.deepEqual(changes, ['POST /accounts/account/d1/database', 'PUT /zones/zone/certificate_authorities/hostname_associations']);
  assert.deepEqual(hosts, ['existing.example.org', 'mtls.example.org']);
});

function zoneSettings(values: Record<string, unknown>, ignoreWrites = false) {
  const changes: string[] = [];
  const api = (async (path: string, method = 'GET', body?: { value: string }) => {
    const match = /^\/zones\/zone\/settings\/(min_tls_version|tls_1_3|ciphers)$/.exec(path);
    assert.ok(match, 'Unexpected Cloudflare call: ' + path);
    const setting = match[1];
    if (method === 'PATCH') {
      changes.push(setting + '=' + body!.value);
      if (!ignoreWrites) values[setting] = body!.value;
    } else {
      assert.equal(method, 'GET');
    }
    assert.ok(Object.hasOwn(values, setting), 'Unexpected setting: ' + setting);
    return { value: values[setting] };
  }) as Api;
  return { api, changes };
}

test('default TLS check accepts TLS 1.3 or restricted TLS 1.2 without hostname APIs or zone changes', async () => {
  for (const values of [
    { min_tls_version: '1.3', tls_1_3: 'on' },
    { min_tls_version: '1.3', tls_1_3: 'zrt' },
    { min_tls_version: '1.2', ciphers: ['ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES256-GCM-SHA384'] },
  ]) {
    const { api, changes } = zoneSettings(values);
    assert.equal(await ensureFapiTls(api, zone), values.min_tls_version);
    assert.deepEqual(changes, []);
  }
});

test('a normal deployment refuses insecure or unknown TLS settings before modifying the zone', async () => {
  for (const values of [
    { min_tls_version: '1.0' }, { min_tls_version: '1.1' }, { min_tls_version: null },
    { min_tls_version: '1.2', ciphers: [] },
    { min_tls_version: '1.2', ciphers: ['ECDHE-RSA-AES128-GCM-SHA256', 'AES128-SHA'] },
    { min_tls_version: '1.3', tls_1_3: 'off' },
    { min_tls_version: '1.3', tls_1_3: null },
  ]) {
    const { api, changes } = zoneSettings(values);
    await assert.rejects(ensureFapiTls(api, zone), /FAPI|確認できません/);
    assert.deepEqual(changes, []);
  }
});

test('zone-wide TLS changes require the exact zone name and are idempotent', async () => {
  const { api, changes } = zoneSettings({ min_tls_version: '1.0', tls_1_3: 'off' });
  for (const wrong of ['', 'example.org.evil', 'https://example.org', 'other.org']) {
    await assert.rejects(ensureFapiTls(api, zone, wrong), /一致しません/);
  }
  assert.deepEqual(changes, []);
  assert.equal(await ensureFapiTls(api, zone, zone.name), '1.3');
  assert.equal(await ensureFapiTls(api, zone, zone.name), '1.3');
  assert.equal(await ensureFapiTls(api, zone), '1.3');
  assert.deepEqual(changes, ['tls_1_3=on', 'min_tls_version=1.3']);
});

test('verify TLS 1.3 before raising the minimum and check the new minimum before publishing', async () => {
  for (const toggle of ['off', 'on']) {
    const { api, changes } = zoneSettings({ min_tls_version: '1.2', tls_1_3: toggle }, true);
    await assert.rejects(ensureFapiTls(api, zone, zone.name), /変更を確認できません/);
    assert.deepEqual(changes, [toggle === 'off' ? 'tls_1_3=on' : 'min_tls_version=1.3']);
  }
});

test('TLS 1.3 deployment probes require success followed by an explicit TLS 1.2 rejection', async () => {
  const host = 'mtls.example.org';
  const rejected = Object.assign(new Error('protocol version'), { code: 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION' });
  const versions: string[] = [];
  await verifyTls13Only(host, async (name, version) => {
    assert.equal(name, host);
    versions.push(version);
    if (version === 'TLSv1.2') throw rejected;
  });
  assert.deepEqual(versions, ['TLSv1.3', 'TLSv1.2']);
  await assert.rejects(verifyTls13Only(host, async () => {}), /still accepts TLS 1.2/);
  await assert.rejects(verifyTls13Only(host, async () => { throw rejected; }), /protocol version/);
  await assert.rejects(verifyTls13Only(host, async (_, version) => {
    if (version === 'TLSv1.2') throw new Error('timeout');
  }), /timeout/);
});

test('credential backup reads existing ciphertext, encrypts updates and rejects the wrong worker', async () => {
  const db = new DatabaseSync(':memory:');
  migrate(db);
  const worker = { uuid: 'db', name: 'oidc' };
  const api = (async (path: string, method: string, body: { sql: string; params: string[] }) => {
    assert.equal(path, '/accounts/account/d1/database/db/query');
    assert.equal(method, 'POST');
    return [{ success: true, results: db.prepare(body.sql).all(...body.params) }];
  }) as Api;
  const backup = credentialBackup(api, zone, worker, 'key');
  assert.equal(await backup.load(), undefined);
  const prior = createDeploymentCredentials(false);
  db.prepare('INSERT INTO certification_state VALUES (1, ?)').run(seal(prior, 'key', 'account/zone/oidc'));
  assert.deepEqual(await backup.load(), prior);
  const updated = createDeploymentCredentials(false);
  await backup.save(updated);
  const value = db.prepare('SELECT payload FROM certification_state').get()?.payload;
  assert.ok(typeof value === 'string' && !value.includes(updated.nonce));
  assert.deepEqual(unseal(value, 'key', 'account/zone/oidc'), updated);
  await assert.rejects(credentialBackup(api, zone, { ...worker, name: 'logout' }, 'key').load(), /復号/);
  db.close();
});

test('encrypted deployment state is reusable only with the same key and context', async () => {
  const state = createDeploymentCredentials(true);
  const target = { profile: 'sp' as const, issuer: 'https://op.example.org', mtls: 'https://mtls.example.org', suite: 'https://suite.example.org' };
  const initial = await createPlans(target, state, async id => ({ id, subject: 'CN=' + id, cert: 'cert', key: 'key', expires: '2099-01-01' }));
  const data = seal(state, 'token', 'zone/worker');
  assert.ok(!data.includes(state.nonce));
  assert.throws(() => unseal(data, 'other-token', 'zone/worker'));
  assert.throws(() => unseal(data, 'token', 'other/worker'));
  const restored = unseal(data, 'token', 'zone/worker');
  const repeated = await createPlans(target, restored, async () => { throw new Error('unnecessary certificate issued'); });
  assert.deepEqual(initial, repeated);
  for (const client of repeated.clients) {
    assert.equal(JSON.stringify(client.keys).includes('"d":'), false);
    assert.notEqual(client.dpopBoundAccessTokens, client.tlsClientCertificateBoundAccessTokens);
  }
});

test('one deploy targets six independent issuers and four mTLS aliases even if a Worker fails', async t => {
  const suite = 'https://suite.example.org';
  const targets = providerTargets(zone, suite, 'deploy');
  assert.deepEqual(providerTargets(zone, suite, 'dry-run'), targets);
  assert.deepEqual(providerTargets(zone, suite, 'plans'), targets);
  assert.deepEqual(providerTargets(zone, suite, 'rotate-oidc-key'), [targets[0]]);
  assert.equal(new Set(targets.map(t => t.name)).size, 6);
  assert.equal(new Set(targets.flatMap(t => t.mtls ? [t.issuer, t.mtls] : [t.issuer])).size, 10);
  assert.equal(targets.reduce((n, t) => n + planCounts[t.profile], 0), 73);
  const dir = mkdtempSync(join(tmpdir(), 'op-deploy-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const summary = join(dir, 'summary.md');
  t.mock.method(console, 'log', () => {});
  t.mock.method(console, 'error', () => {});
  const attempts: string[] = [];
  await assert.rejects(runProviders('deploy', targets, async ({ profile }) => {
    attempts.push(profile);
    if (profile === 'logout' || profile === 'jar') throw new Error('private value');
  }, summary), /logout, jar/);
  assert.deepEqual(attempts, ['oidc', 'logout', 'sp', 'jar', 'jarm', 'both']);
  const report = readFileSync(summary, 'utf8');
  assert.equal(report.match(/FAILED/g)?.length, 2);
  assert.equal(report.match(/ OK /g)?.length, 4);
  assert.ok(!report.includes('private value'));
});

test('seed data goes directly to the selected D1 database and partial failures stop publication', async () => {
  const sql = 'SELECT 1; SELECT 2;';
  const api = (async (path, method, body) => {
    assert.equal(path, '/accounts/account/d1/database/db-id/query');
    assert.equal(method, 'POST');
    assert.deepEqual(body, { sql });
    return [{ success: true }, { success: false }];
  }) as Api;
  await assert.rejects(seedDatabase(api, zone, 'db-id', sql), /D1/);
  await seedDatabase((async () => [{ success: true }]) as Api, zone, 'db-id', sql);
});
