import { applyOidc } from './src/apply.js';
import { createSigningKeyProvider } from './signing-key.js';
import { worker } from './cloudflare.js';

export default worker((app, env) => {
  applyOidc(app, {
    config: {
      issuer: env.ISSUER,
      allowNonPkceAuthorizationCodeFlow: true,
    },
    signingKeyProvider: createSigningKeyProvider(env.SIGNING_KEY),
  });
});
