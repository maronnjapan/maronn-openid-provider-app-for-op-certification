/** Local-only fixtures. The deployed worker never imports this file. */
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { getPlatformProxy, unstable_splitSqlQuery } from 'wrangler';
import { database, type Env } from './cloudflare.js';
import { registerClient } from './src/db/clients.js';
import { SCHEMA_SQL } from './src/db/schema.js';
import { registerDevelopmentUsers } from './src/development.js';

process.umask(0o077);
mkdirSync('.wrangler', { recursive: true });

function signingKey(alg: 'RS256' | 'ES256') {
  const { privateKey } = alg === 'ES256'
    ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { ...privateKey.export({ format: 'jwk' }), kid: randomUUID(), alg, use: 'sig' };
}

if (!existsSync('.dev.vars')) {
  const keys = [signingKey('ES256'), signingKey('RS256')];
  const nonce = randomBytes(32).toString('base64url');
  writeFileSync('.dev.vars', "SIGNING_KEY='" + JSON.stringify(keys) + "'\nDPOP_NONCE_SECRET=" + nonce + "\n", { flag: 'wx' });
}

const { env, dispose } = await getPlatformProxy<Env>({ configPath: 'wrangler.jsonc', remoteBindings: false });
try {
  await env.DB.batch(unstable_splitSqlQuery(SCHEMA_SQL).map(sql => env.DB.prepare(sql)));
  const db = database(env.DB);
  await registerDevelopmentUsers(db);
  const file = '.wrangler/client.jwk';
  if (!existsSync(file)) {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const key = { ...privateKey.export({ format: 'jwk' }), kid: randomUUID(), alg: 'PS256', use: 'sig' };
    writeFileSync(file, JSON.stringify(key), { flag: 'wx' });
  }
  const { kty, n, e, kid, alg, use } = JSON.parse(readFileSync(file, 'utf8'));
  const keys = [{ kty, n, e, kid, alg, use }];
  await registerClient(db, {
    clientId: 'local-client', clientType: 'confidential',
    redirectUris: ['http://127.0.0.1:3000/callback'],
    tokenEndpointAuthMethods: ['private_key_jwt'], tokenEndpointAuthSigningAlg: 'PS256',
    keys: { private_key_jwt: { keys }, request_object: { keys } }, requestObjectSigningAlg: 'PS256',
    dpopBoundAccessTokens: true, idTokenSignedResponseAlg: 'ES256',
    grantTypes: ['authorization_code', 'refresh_token'], responseTypes: ['code'], scope: ['openid', 'accounts'],
  });
  console.log('Local discovery: ' + env.ISSUER + '/.well-known/openid-configuration');
} finally {
  await dispose();
}
