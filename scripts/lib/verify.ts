import { request } from 'node:https';
import { connect } from 'node:tls';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import type { ClientCertificate, DeploymentCredentials } from './credentials.js';
import type { Target } from './plans.js';
import { ScriptError } from './log.js';

export type Send = (req: Request, certificate?: ClientCertificate) => Promise<Response>;

/** Never follow a redirect with the client's key or a bearer token. */
const sendRequest: Send = async (req, certificate) => {
  const signal = AbortSignal.timeout(10000);
  if (!certificate) return fetch(req, { signal, redirect: 'error' });
  const body = req.body ? await req.text() : undefined;
  return new Promise((resolve, reject) => {
    const outgoing = request(req.url, {
      key: certificate.key, cert: certificate.cert, agent: false, signal,
      method: req.method, headers: Object.fromEntries(req.headers),
    }, res => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { data += chunk; });
      res.on('error', reject);
      res.on('end', () => resolve(new Response(data || null, { status: res.statusCode ?? 502 })));
    });
    outgoing.on('error', reject);
    outgoing.end(body);
  });
};

async function json(res: Response, operation: string) {
  if (!res.ok) throw new Error(operation + ' HTTP ' + res.status);
  try {
    return await res.json() as Record<string, unknown>;
  } catch {
    throw new Error(operation + ' did not return JSON');
  }
}

/** Verify a deployment, including key rotation and the actual TLS client identity on each alias. */
export async function probe(target: Target, credentials: DeploymentCredentials, send: Send = sendRequest) {
  const { issuer, mtls, profile } = target;
  const doc = await json(await send(new Request(issuer + '/.well-known/openid-configuration')), 'Discovery');
  if (doc.issuer !== issuer || doc.jwks_uri !== issuer + '/.well-known/jwks.json') throw new Error('Invalid issuer or JWKS URI');
  const jwks = await json(await send(new Request(doc.jwks_uri, { cache: 'no-store' })), 'JWKS');
  const keys = jwks.keys;
  if (!Array.isArray(keys) || !credentials.signing.every(key => keys.some(pub => pub.kid === key.kid && pub.alg === key.alg))) {
    throw new Error('Expected signing keys are missing');
  }
  if (!mtls) return;
  const aliases = doc.mtls_endpoint_aliases as Record<string, string> | undefined;
  if (aliases?.token_endpoint !== mtls + '/token' || aliases.introspection_endpoint !== mtls + '/introspect') {
    throw new Error('Invalid mTLS aliases');
  }
  // RFC 7662 returns active=false for an unknown token only after authenticating the client.
  const id = profile + '-mtls-mtls-client';
  const cert = credentials.certificates[id];
  const other = credentials.certificates[id + '2'];
  if (!cert || !other) throw new Error('Missing mTLS client certificate');
  const introspect = () => new Request(mtls + '/introspect', {
    method: 'POST', body: new URLSearchParams({ client_id: id, token: randomUUID() }),
  });
  const result = await json(await send(introspect(), cert), 'Introspection');
  if (result.active !== false) throw new Error('Unexpected active token');
  const mismatch = await send(introspect(), other);
  if (mismatch.status !== 401) throw new Error('Unexpected result for mismatched certificate HTTP ' + mismatch.status);
  if (profile !== 'sp') return;

  const client_id = 'cc-mtls-mtls-client';
  const client = credentials.certificates[client_id];
  if (!client) throw new Error('Missing client credentials certificate');
  const token = await json(await send(new Request(mtls + '/token', {
    method: 'POST', body: new URLSearchParams({ grant_type: 'client_credentials', client_id, scope: 'accounts' }),
  }), client), 'Client credentials');
  if (typeof token.access_token !== 'string' || !token.access_token) throw new Error('Missing access token');
  const accounts = () => new Request(mtls + '/accounts', { headers: { Authorization: 'Bearer ' + token.access_token } });
  if ((await send(accounts(), client)).status !== 200 || (await send(accounts(), cert)).status !== 401) {
    throw new Error('Token binding failed');
  }
}

/** Check the edge handshake itself, without sending HTTP headers, credentials or keys. */
function handshake(host: string, version: 'TLSv1.3' | 'TLSv1.2') {
  return new Promise<void>((resolve, reject) => {
    const socket = connect({ host, port: 443, servername: host, minVersion: version, maxVersion: version });
    socket.setTimeout(10000, () => socket.destroy(new Error(host + ' TLS handshake timed out')));
    socket.once('error', reject);
    socket.once('secureConnect', () => {
      socket.destroy();
      resolve();
    });
  });
}

export async function verifyTls13Only(host: string, connectWith = handshake) {
  await connectWith(host, 'TLSv1.3');
  try {
    await connectWith(host, 'TLSv1.2');
  } catch (error) {
    // An unreachable server, bad certificate or timeout is not proof of a protocol rejection.
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION' || code === 'ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE') return;
    throw error;
  }
  throw new Error(host + ' still accepts TLS 1.2');
}

/** Give DNS, custom domains, Worker code and certificate settings time to propagate. */
export async function verify(target: Target, credentials: DeploymentCredentials, minimumTls?: '1.2' | '1.3') {
  const hosts = [target.issuer, ...(target.mtls ? [target.mtls] : [])].map(url => new URL(url).hostname);
  for (let i = 0; i < 48; i++) {
    try {
      if (minimumTls === '1.3') {
        for (const host of hosts) await verifyTls13Only(host);
      }
      await probe(target, credentials);
      if (minimumTls === '1.3') console.log('  TLS 1.3 accepted and TLS 1.2 rejected: ' + hosts.join(', '));
      return;
    } catch (error) {
      if (i === 47) throw new ScriptError(target.issuer + ' の動作確認に失敗しました。' + String(error));
      await delay(5000);
    }
  }
}
