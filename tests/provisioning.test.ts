import test from 'node:test';
import assert from 'node:assert/strict';
import { createMaterial, seal, unseal } from '../scripts/lib/material.js';
import { createPlans } from '../scripts/lib/plans.js';
import { database, enableMtls, secureHost, selectZone, type Api } from '../scripts/lib/cloudflare.js';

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

test('TLS restrictions apply only to the certification hostname and fail closed on insecure defaults', async () => {
  const changes: string[] = [];
  await secureHost((async (path: string, method: string) => { changes.push(method + ' ' + path); }) as Api, zone, 'op.example.org');
  assert.deepEqual(changes, [
    'PUT /zones/zone/hostnames/settings/min_tls_version/op.example.org',
    'PUT /zones/zone/hostnames/settings/ciphers/op.example.org',
  ]);
  await assert.rejects(secureHost((async (_path: string, method: string) => {
    if (method === 'PUT') throw new Error('Not permitted');
    return { value: '1.0' };
  }) as Api, zone, 'op.example.org'), /Advanced Certificate Manager/);
});

test('encrypted deployment state is reusable only with the same key and context', async () => {
  const state = createMaterial(true);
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
