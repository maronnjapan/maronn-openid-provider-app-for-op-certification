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

if (!existsSync('.dev.vars')) {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const key = { ...privateKey.export({ format: 'jwk' }), kid: randomUUID(), alg: 'RS256', use: 'sig' };
  writeFileSync('.dev.vars', "SIGNING_KEY='" + JSON.stringify(key) + "'\n", { flag: 'wx' });
}

const { env, dispose } = await getPlatformProxy<Env>({ configPath: 'wrangler.jsonc', remoteBindings: false });
try {
  await env.DB.batch(unstable_splitSqlQuery(SCHEMA_SQL).map(sql => env.DB.prepare(sql)));
  const db = database(env.DB);
  await registerDevelopmentUsers(db);
  const file = '.wrangler/client-secret';
  if (!existsSync(file)) writeFileSync(file, randomBytes(32).toString('base64url'), { flag: 'wx' });
  await registerClient(db, {
    clientId: 'local-client', clientType: 'confidential',
    redirectUris: ['http://127.0.0.1:3000/callback'],
    tokenEndpointAuthMethods: ['client_secret_basic'], clientSecret: readFileSync(file, 'utf8'),
    postLogoutRedirectUris: ['http://127.0.0.1:3000/logged-out'],
    grantTypes: ['authorization_code', 'refresh_token'], responseTypes: ['code'],
  });
  console.log('Local discovery: ' + env.ISSUER + '/.well-known/openid-configuration');
} finally {
  await dispose();
}
