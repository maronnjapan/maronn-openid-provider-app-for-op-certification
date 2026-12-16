import assert from 'node:assert/strict';
import { createDeploymentCredentials } from '../scripts/lib/credentials.js';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { database, migrate } from './database.js';
import { probe } from '../scripts/lib/verify.js';
import { createPlans, seedSql, type Target } from '../scripts/lib/plans.js';
import type { Profile } from '../scripts/lib/profiles.js';

const profile = process.argv[2] as Profile;
const { default: op } = await import('../generated/' + profile + '/worker.js');
const issuer = 'https://op.example.org';
const mtls = 'https://mtls.example.org';
const state = createDeploymentCredentials(profile !== 'logout');
const db = new DatabaseSync(':memory:');
migrate(db);
const target: Target = { issuer, profile, suite: 'https://suite.example.org', ...(profile === 'logout' ? {} : { mtls }) };
const env = { DB: database(db), ISSUER: issuer, MTLS_ORIGIN: target.mtls, SIGNING_KEY: JSON.stringify(state.signing), DPOP_NONCE_SECRET: state.nonce };
const response = await op.fetch(new Request(issuer + '/.well-known/openid-configuration'), env);
assert.equal(response.status, 200);
const doc = await response.json();
const { plans, clients } = await createPlans(target, state, async id => ({
  id, subject: id, key: '', cert: '', expires: '2099-01-01',
}));
assert.equal(new Set(plans.map(p => p.config.alias)).size, plans.length);
if (profile === 'logout') {
  assert.equal(plans.length, 24);
  assert.equal(doc.end_session_endpoint, issuer + '/logout');
  assert.ok(doc.check_session_iframe);
  assert.ok(doc.frontchannel_logout_supported && doc.backchannel_logout_supported);
} else {
  assert.equal(plans.length, 8);
  assert.equal(doc.require_pushed_authorization_requests, true);
  assert.equal(!!doc.require_signed_request_object, profile !== 'jarm');
  assert.equal(doc.response_modes_supported.includes('jwt'), profile !== 'jar');
  assert.deepEqual(doc.response_types_supported, ['code']);
  assert.equal(doc.mtls_endpoint_aliases.token_endpoint, mtls + '/token');
}

db.exec(await seedSql(clients, state));
await probe(target, state, async (req, cert) => {
  if (cert) Object.assign(req, { cf: { tlsClientAuth: {
    certPresented: '1', certVerified: 'SUCCESS', certRevoked: '0', certSubjectDNRFC2253: cert.subject,
    certFingerprintSHA256: createHash('sha256').update(cert.id).digest('hex'),
  } } });
  return op.fetch(req, env);
});
db.close();
