import { defineFeature } from '../feature.js';
import './config.js';
import { logoutPage } from './endpoints/logout/page.js';

/**
 * OpenID Connect RP-Initiated Logout 1.0: the end session endpoint GET|POST
 * /logout and its confirmation POST /logout/approve. A client registers its
 * post_logout_redirect_uri values as client metadata (config.ts), or through
 * POST /register with dynamic-client-registration.
 */
export const rpInitiatedLogout = defineFeature({
  id: 'rp-initiated-logout',
  routes: [
    { path: '/logout', app: logoutPage, methods: ['GET', 'POST'], subpaths: { '/approve': ['POST'] } },
  ],
  // RP-Initiated Logout 1.0 §2.1 metadata.
  discovery: (issuer) => ({ end_session_endpoint: `${issuer}/logout` }),
});
