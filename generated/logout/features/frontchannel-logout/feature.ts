import { defineFeature } from '../feature.js';
import './config.js';
import { frontchannelLogoutUrisOf } from './logout-uris.js';

/**
 * OpenID Connect Front-Channel Logout 1.0: when the end session endpoint of
 * rp-initiated-logout ends a browser session, the logout page opens the
 * frontchannel_logout_uri of every client that logged in with that session in a
 * hidden iframe, with iss and sid added (logout-uris.ts), and goes to the
 * post_logout_redirect_uri once the iframes have loaded. The ID Tokens of a
 * browser session carry the same sid. A client registers the URI as
 * frontchannelLogoutUri (config.ts), or as frontchannel_logout_uri through POST
 * /register. The feature serves no endpoint of its own: the page is the one of
 * the logout endpoint.
 */
export const frontchannelLogout = defineFeature({
  id: 'frontchannel-logout',
  // Front-Channel Logout 1.0 §3 metadata. The ID Tokens carry sid too (§3, OIDC Discovery 1.0 §3 claims_supported).
  discovery: () => ({
    frontchannel_logout_supported: true,
    frontchannel_logout_session_supported: true,
    claims_supported: ['sid'],
  }),
  session: {
    // Front-Channel Logout 1.0 §3: sid in the ID Tokens, and the clients each session logged into.
    identifiesSessions: true,
    // Front-Channel Logout 1.0 §2 / §3: the logout URIs of the clients of the session, with iss and sid.
    ended: frontchannelLogoutUrisOf,
  },
});
