import { applyOidc } from './apply.js';
import { createProviderConfig } from './config.js';
import { createDatabase, createProviderStores } from './db/index.js';
import { certificatePolicy } from './features/mtls/certificate.js';
import { mtlsRequestOf } from './features/mtls/request.js';
import { readCertificateThumbprint } from './features/mtls/binding.js';
import { verifyCertificateBoundUserInfoAccess } from './features/mtls/steps/verify-certificate-bound-access-token.js';
import { readDpopJkt } from './features/dpop/binding.js';
import { verifyDpopRequestProof } from './features/dpop/proof.js';
import { verifyDpopUserInfoAccess } from './features/dpop/steps/verify-dpop-access-token.js';
import { MTLS_ALIAS_ENDPOINT_PATHS } from './mtls-endpoint-aliases.js';
import { createSigningKeyProvider } from '../../src/keys/signing-key.js';
import { worker } from '../../src/worker.js';

certificatePolicy.source = 'cloudflare';
const paths = new Set(['/par', '/token', '/userinfo', '/introspect', '/revoke']);

export default worker((app, env) => {
  const mtls = env.MTLS_ORIGIN;
  if (!mtls || !env.DPOP_NONCE_SECRET) throw new Error('FAPI bindings are required');
  const config = createProviderConfig({
    issuer: env.ISSUER,
    mtlsEndpointAliases: Object.fromEntries(Object.entries(MTLS_ALIAS_ENDPOINT_PATHS)
      .filter(([, path]) => paths.has(path)).map(([name, path]) => [name, mtls + path])),
  });
  app.use('*', async (c, next) => {
    if (new URL(c.req.url).origin === mtls && !paths.has(c.req.path) && c.req.path !== '/accounts') {
      return c.notFound();
    }
    await next();
  });

  // Protected test resource for the OIDF suite. Token storage, binding and proof
  // verification are shared with the generated UserInfo endpoint.
  app.get('/accounts', async c => {
    const request = c.req.raw;
    const match = /^(Bearer|DPoP) +([^ ,]+)$/i.exec(request.headers.get('Authorization') ?? '');
    const dpop = match?.[1].toLowerCase() === 'dpop';
    const invalid = () => new Response(null, {
      status: 401, headers: { 'WWW-Authenticate': (dpop ? 'DPoP' : 'Bearer') + ' error="invalid_token"', 'Cache-Control': 'no-store' },
    });
    if (!match || (dpop && new URL(request.url).origin !== env.ISSUER)) return invalid();
    const stores = createProviderStores(createDatabase(c));
    const token = match[2];
    const info = await stores.accessTokenStore.get(token);
    if (!info || info.issuer !== env.ISSUER || info.expiresAt <= Date.now() / 1000 || !info.scope.includes('accounts')) return invalid();
    if (dpop ? !readDpopJkt(info) : !readCertificateThumbprint(info)) return invalid();
    try {
      const jkt = dpop ? await verifyDpopRequestProof({
        config, clientAssertionJtiStore: stores.clientAssertionJtiStore, dpopNonceSecret: env.DPOP_NONCE_SECRET,
      }, request.headers.get('DPoP') ?? '', { method: 'GET', path: '/accounts', accessToken: token }) : undefined;
      verifyDpopUserInfoAccess(info, jkt);
      await verifyCertificateBoundUserInfoAccess(info, mtlsRequestOf(request));
    } catch {
      return invalid();
    }
    return Response.json({ accounts: [] }, {
      headers: { 'Cache-Control': 'no-store', 'x-fapi-interaction-id': request.headers.get('x-fapi-interaction-id') || crypto.randomUUID() },
    });
  });
  applyOidc(app, { config, signingKeyProvider: createSigningKeyProvider(env.SIGNING_KEY), dpopNonceSecret: env.DPOP_NONCE_SECRET });
});
