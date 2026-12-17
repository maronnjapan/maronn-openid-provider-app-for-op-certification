/**
 * The settings of Back-Channel Logout and its client metadata, added to
 * RegisteredClient (config.ts).
 *
 * Read by the signing of the Logout Tokens (logout-token.ts) and their
 * delivery (delivery.ts):
 *
 * - logoutTokenExpiresIn: the seconds after its iat a Logout Token expires
 *   (its exp claim). Back-Channel Logout 1.0 §2.4 recommends a short
 *   lifetime: the RP receives it at once, and only replays need a later exp.
 * - requestTimeoutMs: how long the OP waits for one RP to answer a logout
 *   request before it gives up on that request. The requests are sent in
 *   parallel, so the logout endpoint answers after about this long at most.
 *
 * A client registers the URI the OP POSTs its Logout Tokens to in
 * backchannelLogoutUri below, or as backchannel_logout_uri through POST
 * /register (dynamic-client-registration,
 * steps/validate-backchannel-logout-metadata.ts). backchannelLogoutUriOf()
 * (client-metadata.ts) reads either.
 */
import { shared } from '../../shared.js';

export const backchannelLogoutConfig = shared('backchannelLogoutConfig', () => ({
  logoutTokenExpiresIn: 120,
  requestTimeoutMs: 5000,
}));

declare module '../../config.js' {
  interface RegisteredClient {
    /**
     * EXTENSION (backchannel-logout): the backchannel_logout_uri client
     * metadata (Back-Channel Logout 1.0 §2.2). When the logout endpoint ends a
     * browser session the client logged into, the OP POSTs a Logout Token
     * here. It is sent only to an https URL of a public host, the rule of a
     * jwks_uri (allowInsecureClientJwksUri of config.ts lets http, localhost
     * and private addresses through, for development only). Omitted: the
     * client is not told of the logout. The memory database keeps it with
     * the client, the SQL and key-value databases in the payload of the
     * client. A client registered through POST /register
     * (dynamic-client-registration) has it as backchannel_logout_uri in
     * registrationMetadata instead.
     */
    backchannelLogoutUri?: string;
    /**
     * EXTENSION (backchannel-logout): the
     * backchannel_logout_session_required client metadata (Back-Channel
     * Logout 1.0 §2.2): true when the client needs the sid claim in its
     * Logout Tokens. The OP puts sid into every Logout Token and every ID
     * Token of a browser session whatever this value says, so nothing reads
     * it; POST /register stores it and returns it in its response. Default
     * false.
     */
    backchannelLogoutSessionRequired?: boolean;
  }
}
