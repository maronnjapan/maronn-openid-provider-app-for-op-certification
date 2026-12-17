import assert from 'node:assert/strict';
import { constants, randomUUID, createHash, createPrivateKey, sign, generateKeyPairSync } from 'node:crypto';
import { database, migrate } from './database.js';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { probe, type Send } from '../scripts/lib/verify.js';
import type { Env } from '../apps/sp/cloudflare.js';
import { createPlans, seedSql, responseTypes, type Target } from '../scripts/lib/plans.js';
import { createDeploymentCredentials, signingKey, type DeploymentCredentials } from '../scripts/lib/credentials.js';
import { SCHEMA_SQL } from '../apps/sp/src/db/schema.js';
import { createProviderStores } from '../apps/sp/src/db/stores.js';
import { createDatabase } from '../apps/sp/cloudflare.js';
import type { Context } from 'hono';
import type { Profile } from '../scripts/lib/profiles.js';

const issuer = 'https://op.example.org';
const mtls = 'https://mtls.example.org';
const suite = 'https://suite.example.org';
const fakeCertificate = async (id: string) => ({
  id, subject: 'CN=' + id, cert: 'fixture-cert', key: 'fixture-key', expires: '2099-01-01',
});

function bindings(db: DatabaseSync, state: DeploymentCredentials): Env {
  return { DB: database(db), ISSUER: issuer, MTLS_ORIGIN: mtls, SIGNING_KEY: JSON.stringify(state.signing), DPOP_NONCE_SECRET: state.nonce };
}

test('the migration keeps existing client credentials and foreign keys', () => {
  const db = new DatabaseSync(':memory:');
  migrate(db, true);
  assert.equal(db.prepare('SELECT secret FROM client_secrets').get()?.secret, 'old-hash');
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
  db.exec('DELETE FROM clients');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM client_secrets').get()?.n, 0);
  db.close();
});

test('D1 and the generated OP agree on the PAR and dynamic registration schema', () => {
  const migrated = new DatabaseSync(':memory:');
  const generated = new DatabaseSync(':memory:');
  migrate(migrated);
  generated.exec(SCHEMA_SQL);
  for (const table of ['pushed_authorization_requests', 'dynamically_registered_clients']) {
    const columns = 'SELECT * FROM pragma_table_info(?) ORDER BY cid';
    const expected = generated.prepare(columns).all(table);
    assert.ok(expected.length > 0);
    assert.deepEqual(migrated.prepare(columns).all(table), expected);
    const indexes = 'SELECT * FROM pragma_index_list(?) ORDER BY name';
    assert.deepEqual(migrated.prepare(indexes).all(table), generated.prepare(indexes).all(table));
  }
  migrated.close();
  generated.close();
});

test('migration preserves a pending PAR and a dynamic registration with the same legacy key', async () => {
  const db = new DatabaseSync(':memory:');
  const requestUri = 'urn:ietf:params:oauth:request_uri:old';
  const request = { requestUri, clientId: 'rp', params: { scope: 'openid', state: '日本語' },
    createdAt: new Date('2026-01-02T12:34:56.123Z'), expiresAt: new Date('2026-01-02T12:35:56.789Z') };
  const registration = { clientId: requestUri, clientType: 'confidential', clientSecretHash: 'old-hash',
    keys: { private_key_jwt: { keys: [{ kty: 'RSA', kid: 'original' }] } } };
  const purgeAfter = Math.ceil(request.expiresAt.getTime() / 1000) + 600;
  migrate(db, false, () => {
    const insert = db.prepare('INSERT INTO feature_records VALUES (?, ?, ?, ?)');
    insert.run('par', requestUri, JSON.stringify(request), purgeAfter);
    insert.run('dcr', requestUri, JSON.stringify(registration), null);
  });
  const stores = createProviderStores(createDatabase({ env: { DB: database(db) } } as Context));
  assert.equal(db.prepare("SELECT name FROM sqlite_schema WHERE name = 'feature_records'").get(), undefined);
  assert.equal(db.prepare('SELECT purge_after FROM pushed_authorization_requests').get()?.purge_after, purgeAfter);
  assert.deepEqual(await stores.parStore!.read!(requestUri), request);
  assert.deepEqual(await stores.parStore!.consume(requestUri), request);
  assert.equal(await stores.parStore!.consume(requestUri), null);
  assert.equal(await stores.dynamicClientStore!.count(), 1);
  assert.deepEqual(await stores.dynamicClientStore!.get(requestUri), registration);
  db.close();
});

test('migration refuses to discard unknown records', () => {
  const db = new DatabaseSync(':memory:');
  assert.throws(() => migrate(db, false, () => {
    db.exec("INSERT INTO feature_records VALUES ('other', 'id', '{}', NULL)");
  }), /unsupported_rows/);
  assert.equal(db.prepare('SELECT feature FROM feature_records').get()?.feature, 'other');
  db.close();
});

test('all six OIDC response types, registration across isolates, and overlapping rotation keys', async () => {
  const { default: op } = await import('../apps/oidc/worker.js');
  const db = new DatabaseSync(':memory:');
  migrate(db);
  const state = createDeploymentCredentials(false);
  state.signing.unshift(signingKey('RS256'));
  const { plans, clients } = await createPlans({ issuer, suite, profile: 'oidc' }, state, fakeCertificate);
  assert.equal(plans.length, 13);
  assert.deepEqual(plans.filter(p => p.name.includes('dynamic')).map(p => p.variant.response_type), responseTypes);
  const sql = await seedSql(clients, state);
  assert.ok(!sql.includes(state.passwords['test-user']));
  assert.ok(!sql.includes(state.clientSecrets['basic-client']));
  db.exec(sql);
  db.exec(sql);
  const request = (path: string, init?: RequestInit) => op.fetch(new Request(issuer + path, init), bindings(db, state));
  const doc = await (await request('/.well-known/openid-configuration')).json() as Record<string, string[]>;
  assert.deepEqual(new Set(doc.response_types_supported), new Set(responseTypes));
  assert.ok(doc.response_modes_supported.includes('form_post'));
  const jwks = await (await request('/.well-known/jwks.json')).json() as { keys: JsonWebKey[] };
  assert.equal(jwks.keys.length, 2);
  assert.ok(jwks.keys.every(k => !k.d && !k.p));
  await probe({ issuer, suite, profile: 'oidc' }, state, async req => op.fetch(req, bindings(db, state)));
  const stale = { ...state, signing: [signingKey('RS256')] };
  await assert.rejects(probe({ issuer, suite, profile: 'oidc' }, stale, async req => op.fetch(req, bindings(db, state))), /keys/);
  const redirect_uri = suite + '/return';
  const registered = await request('/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [redirect_uri], token_endpoint_auth_method: 'client_secret_basic' }) });
  assert.equal(registered.status, 201);
  const { client_id, client_secret } = await registered.json() as Record<string, string>;
  const row = db.prepare('SELECT registration FROM dynamically_registered_clients WHERE client_id = ?').get(client_id);
  assert.ok(row && client_secret && !String(row.registration).includes(client_secret));
  const login = await request('/authorize?' + new URLSearchParams({ client_id, redirect_uri, scope: 'openid', response_type: 'code' }));
  assert.equal(login.status, 302);
  assert.equal(login.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(login.headers.get('strict-transport-security'), 'max-age=31536000');
  assert.equal(new URL(login.headers.get('location')!, issuer).pathname, '/login');
  db.close();
});

test('PAR is readable while pending and consumed once across distinct store instances', async () => {
  const db = new DatabaseSync(':memory:');
  migrate(db);
  const create = () => createProviderStores(createDatabase({ env: { DB: database(db) } } as Context)).parStore!;
  const record = { requestUri: 'urn:ietf:params:oauth:request_uri:test', clientId: 'client',
    params: { scope: 'openid' }, createdAt: new Date(), expiresAt: new Date(Date.now() + 60000) };
  await create().save(record);
  assert.deepEqual(await create().read!(record.requestUri), record);
  const result = await Promise.all([create().consume(record.requestUri), create().consume(record.requestUri)]);
  assert.equal(result.filter(Boolean).length, 1);
  assert.equal(await create().read!(record.requestUri), null);
  db.close();
});

function jwt(header: object, claims: object, key: ReturnType<typeof createPrivateKey>, pss = false) {
  const encode = (obj: object) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const body = encode(header) + '.' + encode(claims);
  const signature = sign('sha256', Buffer.from(body), pss ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : { key, dsaEncoding: 'ieee-p1363' });
  return body + '.' + signature.toString('base64url');
}

test('FAPI plans reject a missing mTLS origin before issuing certificates', async () => {
  await assert.rejects(createPlans({ issuer, suite, profile: 'sp' }, createDeploymentCredentials(true),
    async () => assert.fail('unexpected certificate request')), /mTLS origin/);
});

test('FAPI client credentials, DPoP and verified mTLS bindings, revocation flags and header spoofing', async () => {
  const { default: op } = await import('../apps/sp/worker.js');
  const db = new DatabaseSync(':memory:');
  migrate(db);
  const state = createDeploymentCredentials(true);
  const target: Target = { issuer, mtls, suite, profile: 'sp' };
  const { plans, clients } = await createPlans(target, state, fakeCertificate);
  assert.equal(plans.length, 12);
  for (const { config, variant } of plans) {
    const origin = variant.sender_constrain === 'mtls' ? mtls : issuer;
    assert.equal(config.resource?.resourceUrl, origin + '/accounts');
    assert.ok(config.client && 'jwks' in config.client);
    assert.ok(config.client2 && 'jwks' in config.client2);
    const needsCert = variant.client_auth_type === 'mtls' || variant.sender_constrain === 'mtls';
    assert.equal(!!config.mtls, needsCert);
    assert.equal(!!config.mtls2, needsCert);
  }
  assert.equal(plans.filter(p => p.variant.fapi_profile === 'fapi_client_credentials_grant').length, 4);
  db.exec(await seedSql(clients, state));
  const send = (req: Request) => op.fetch(req, bindings(db, state));
  assert.equal((await send(new Request(mtls + '/authorize'))).status, 404);
  assert.equal((await send(new Request('https://other.example.org/token'))).status, 404);
  const id = 'cc-mtls-mtls-client';
  const auth = { certPresented: '1', certVerified: 'SUCCESS', certRevoked: '0', certSubjectDNRFC2253: 'CN=' + id, certFingerprintSHA256: '21'.repeat(32) };
  const peer = (req: Request, metadata: Partial<typeof auth>) => Object.assign(req, { cf: { tlsClientAuth: metadata } });
  const simulateEdge: Send = async (req, cert) => send(cert ? peer(req, {
    ...auth, certSubjectDNRFC2253: cert.subject,
    certFingerprintSHA256: createHash('sha256').update(cert.id).digest('hex'),
  }) : req);
  await probe(target, state, simulateEdge);
  await assert.rejects(probe(target, state, (req, cert) => simulateEdge(req,
    cert && state.certificates['sp-mtls-mtls-client'])), /mismatched/);
  function token() {
    return new Request(mtls + '/token', { method: 'POST',
      headers: { 'Client-Cert': ':YWJj:', 'cf-cert-verified': 'SUCCESS', 'X-Forwarded-Client-Cert': auth.certSubjectDNRFC2253 },
      body: new URLSearchParams({ client_id: id, grant_type: 'client_credentials', scope: 'accounts' }) });
  }
  assert.equal((await send(token())).ok, false);
  for (const fields of [{ certRevoked: '1' }, { certVerified: 'FAILED' }, { certPresented: '0' }, { certSubjectDNRFC2253: 'CN=other' }]) {
    assert.equal((await send(peer(token(), { ...auth, ...fields }))).ok, false);
  }
  const issued = await send(peer(token(), auth));
  assert.equal(issued.status, 200);
  const { access_token } = await issued.json() as { access_token: string };
  const accounts = () => new Request(mtls + '/accounts', { headers: { Authorization: 'Bearer ' + access_token } });
  assert.equal((await send(accounts())).status, 401);
  assert.equal((await send(peer(accounts(), { ...auth, certFingerprintSHA256: '34'.repeat(32) }))).status, 401);
  assert.equal((await send(peer(accounts(), auth))).status, 200);

  const keyId = 'cc-private-key-jwt-dpop-client';
  const key = state.clientKeys[keyId];
  const iat = Math.floor(Date.now() / 1000);
  const assertion = jwt({ alg: 'PS256', kid: key.kid }, { iss: keyId, sub: keyId, aud: issuer, iat, exp: iat + 60, jti: randomUUID() },
    createPrivateKey({ key, format: 'jwk' }), true);
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const proof = (path: string, accessToken?: string) => jwt(
    { alg: 'ES256', typ: 'dpop+jwt', jwk: pair.publicKey.export({ format: 'jwk' }) },
    { htu: issuer + path, htm: accessToken ? 'GET' : 'POST', iat, jti: randomUUID(),
      ...(accessToken ? { ath: createHash('sha256').update(accessToken).digest('base64url') } : {}) }, pair.privateKey);
  const result = await send(new Request(issuer + '/token', { method: 'POST', headers: { DPoP: proof('/token') },
    body: new URLSearchParams({ client_id: keyId, grant_type: 'client_credentials', scope: 'accounts',
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: assertion }) }));
  assert.equal(result.status, 200);
  const dpop = await result.json() as { access_token: string };
  const headers = { Authorization: 'DPoP ' + dpop.access_token, DPoP: proof('/accounts', dpop.access_token) };
  assert.equal((await send(new Request(issuer + '/accounts', { headers }))).status, 200);
  assert.equal((await send(new Request(issuer + '/accounts', { headers }))).status, 401);
  db.close();
});

for (const profile of ['logout', 'jar', 'jarm', 'both'] as Profile[]) {
  test(profile + ' has independent discovery and plan configuration', async () => {
    // The generated feature settings live per Worker isolate. The child runs with a fresh global object.
    const { execFileSync } = await import('node:child_process');
    execFileSync(process.execPath, ['--import', 'tsx', 'tests/discovery.ts', profile], { stdio: 'inherit' });
  });
}
