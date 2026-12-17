import { defineFeature } from '../feature.js';
import { overwriteBrowserState, sessionStateResponseOf } from './browser-state.js';
import { checkSessionPage } from './endpoints/check-session/page.js';

/**
 * OpenID Connect Session Management 1.0: a successful authorization response of
 * a browser session carries session_state and sets the browser state cookie
 * (browser-state.ts). GET /session/check is the check_session_iframe an RP
 * embeds, and GET /session/check/origin tells its script whether a message came
 * from the origin of a redirect_uri of the client. When the end session
 * endpoint of rp-initiated-logout ends a session, the browser state cookie is
 * overwritten, so the iframe answers "changed". The feature puts no sid into
 * the ID Tokens and records no client: it reads neither.
 */
export const sessionManagement = defineFeature({
  id: 'session-management',
  routes: [
    { path: '/session/check', app: checkSessionPage, methods: ['GET'], subpaths: { '/origin': ['GET'] } },
  ],
  // Session Management 1.0 §3.3 metadata.
  discovery: (issuer) => ({ check_session_iframe: `${issuer}/session/check` }),
  session: {
    // Session Management 1.0 §2: session_state in every successful authentication response, with the browser state cookie.
    authorizationResponse: sessionStateResponseOf,
    // Session Management 1.0 §3.2: a logout changes the browser state, so the iframe answers "changed".
    ended: overwriteBrowserState,
  },
});
