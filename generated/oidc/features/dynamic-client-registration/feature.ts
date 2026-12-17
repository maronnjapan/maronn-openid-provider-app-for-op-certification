import { defineFeature } from '../feature.js';
import { dynamicClientRegistrationConfig, extendDynamicClientRegistrationConfig } from './config.js';
import './dependencies.js';
import { registerApp } from './endpoints/register/pipeline.js';
import {
  dynamicClientStore,
  withDynamicallyRegisteredClientKeys,
  withDynamicallyRegisteredClients,
} from './store.js';

/**
 * OAuth 2.0 Dynamic Client Registration (RFC 7591): POST
 * /register. The clients it issues are kept in the SQL or in-memory store
 * (store.ts) and resolved after the configured clients, so a static
 * registration always wins; the public keys a registration carried (jwks)
 * are handed out by the ClientKeyResolver the same way. Registration
 * management (RFC 7592) is not implemented. The settings, the optional
 * verifier functions (initial access token, software statement) and the
 * custom metadata are in config.ts.
 */
export const dynamicClientRegistration = defineFeature({
  id: 'dynamic-client-registration',
  routes: [{ path: '/register', app: registerApp, methods: ['POST'], cors: 'protected' }],
  // OIDC Discovery 1.0 §3: registration_endpoint.
  discovery: (issuer) => ({ registration_endpoint: `${issuer}/register` }),
  context: ({ deps, options, stores }) => {
    const store = stores.dynamicClientStore ?? dynamicClientStore;
    return {
      dynamicClientStore: store,
      dynamicClientRegistrationConfig: extendDynamicClientRegistrationConfig(dynamicClientRegistrationConfig, options.dynamicClientRegistration),
      clientResolver: withDynamicallyRegisteredClients(deps.clientResolver, store),
      tokenClientResolver: withDynamicallyRegisteredClients(deps.tokenClientResolver, store),
      clientKeyResolver: withDynamicallyRegisteredClientKeys(deps.clientKeyResolver, store),
    };
  },
});
