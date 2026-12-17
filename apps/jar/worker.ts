import { applyOidc } from './src/apply.js';
import { createProviderConfig } from './src/config.js';
import { createDatabase, createProviderStores } from './src/db/index.js';
import { mtlsRequestOf } from './src/features/mtls/request.js';
import { readCertificateThumbprint } from './src/features/mtls/binding.js';
import { verifyCertificateBoundUserInfoAccess } from './src/features/mtls/steps/verify-certificate-bound-access-token.js';
import { readDpopJkt } from './src/features/dpop/binding.js';
import { verifyDpopRequestProof } from './src/features/dpop/proof.js';
import { verifyDpopUserInfoAccess } from './src/features/dpop/steps/verify-dpop-access-token.js';
import { MTLS_ALIAS_ENDPOINT_PATHS } from './src/mtls-endpoint-aliases.js';
import { createSigningKeyProvider } from './signing-key.js';
import { worker } from './cloudflare.js';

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
  // Ask for consent on every authorization and store none. The OIDF user-rejects test logs in with
  // the first client, denies consent, then sends the second client through the same session: with a
  // consent stored by an earlier test, the second client would get a code without a consent page to deny.
  const consentResolver = { hasConsent: async () => false };
  applyOidc(app, { config, signingKeyProvider: createSigningKeyProvider(env.SIGNING_KEY), dpopNonceSecret: env.DPOP_NONCE_SECRET, consentResolver });
});
