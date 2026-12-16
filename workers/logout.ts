import { applyOidc } from './apply.js';
import { createSigningKeyProvider } from '../../src/keys/signing-key.js';
import { worker } from '../../src/worker.js';

export default worker((app, env) => {
  applyOidc(app, {
    config: {
      issuer: env.ISSUER,
      allowNonPkceAuthorizationCodeFlow: true,
    },
    signingKeyProvider: createSigningKeyProvider(env.SIGNING_KEY),
  });
});
