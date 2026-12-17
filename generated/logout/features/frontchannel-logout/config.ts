/**
 * The client metadata of Front-Channel Logout 1.0, added to RegisteredClient
 * (config.ts).
 *
 * The feature has no setting of its own. A client registers the URI the
 * logout page opens in an iframe in frontchannelLogoutUri below, or as
 * frontchannel_logout_uri through POST /register (dynamic-client-registration,
 * steps/validate-frontchannel-logout-metadata.ts). frontchannelLogoutUriOf()
 * (client-metadata.ts) reads either.
 */
export {};

declare module '../../config.js' {
  interface RegisteredClient {
    /**
     * EXTENSION (frontchannel-logout): the frontchannel_logout_uri client
     * metadata (Front-Channel Logout 1.0 §2). When the logout endpoint ends a
     * browser session the client logged into, the logout page opens this URI
     * in a hidden iframe, with the iss and sid query parameters added to the
     * query it has. Front-Channel Logout 1.0 §2 asks for an absolute URI
     * without a fragment whose scheme, host and port are those of one of the
     * redirectUris; POST /register checks that, a client of the settings or
     * the database is not checked. The logout page opens only an http or
     * https URI. Omitted: the client is not told of the logout. The memory
     * database keeps it with the client, the SQL and key-value databases in
     * the payload of the client. A client registered through POST /register
     * (dynamic-client-registration) has it as frontchannel_logout_uri in
     * registrationMetadata instead.
     */
    frontchannelLogoutUri?: string;
    /**
     * EXTENSION (frontchannel-logout): the
     * frontchannel_logout_session_required client metadata (Front-Channel
     * Logout 1.0 §2): true when the client needs the iss and sid query
     * parameters on its logout URI. The OP adds both to every logout URI and
     * puts sid into every ID Token of a browser session whatever this value
     * says, so nothing reads it; POST /register stores it and returns it in
     * its response. Default false.
     */
    frontchannelLogoutSessionRequired?: boolean;
  }
}
