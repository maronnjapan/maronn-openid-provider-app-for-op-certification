import { defineFeature } from '../feature.js';
import './config.js';
import { notifyBackchannelLogout } from './delivery.js';

/**
 * OpenID Connect Back-Channel Logout 1.0: when the end session endpoint of
 * rp-initiated-logout ends a browser session, the OP POSTs a Logout Token to
 * the backchannel_logout_uri of every client that logged in with that session
 * (delivery.ts). The ID Tokens of a browser session carry the sid the Logout
 * Tokens carry. Settings and the client metadata are in config.ts. The feature
 * serves no endpoint of its own.
 */
export const backchannelLogout = defineFeature({
  id: 'backchannel-logout',
  // Back-Channel Logout 1.0 §2.1 metadata. The ID Tokens carry sid too (§2.1, OIDC Discovery 1.0 §3 claims_supported).
  discovery: () => ({
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
    claims_supported: ['sid'],
  }),
  session: {
    // Back-Channel Logout 1.0 §2.1 / §2.3: sid in the ID Tokens, and the clients each session logged into.
    identifiesSessions: true,
    // Back-Channel Logout 1.0 §2.5: the Logout Tokens are sent before the logout endpoint answers; the browser gets nothing.
    ended: async (deps, input) => {
      await notifyBackchannelLogout(deps, input);
      return {};
    },
  },
});
