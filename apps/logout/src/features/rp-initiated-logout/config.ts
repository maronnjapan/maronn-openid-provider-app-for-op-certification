/**
 * The client metadata of RP-Initiated Logout 1.0, added to RegisteredClient
 * (config.ts).
 *
 * The feature has no setting of its own. A client lists the
 * post_logout_redirect_uri values it may send in postLogoutRedirectUris
 * below, or registers them as post_logout_redirect_uris through POST
 * /register (dynamic-client-registration,
 * steps/validate-post-logout-redirect-uris.ts). postLogoutRedirectUrisOf()
 * (client-metadata.ts) reads either. A requested URI is used only on an exact
 * string match for the client the id_token_hint verified for; everything else
 * falls back to the completed page (fail-closed).
 */
export {};

declare module '../../config.js' {
  interface RegisteredClient {
    /**
     * EXTENSION (rp-initiated-logout): the post_logout_redirect_uris client
     * metadata (RP-Initiated Logout 1.0 §3.1). The post_logout_redirect_uri of
     * a logout request is used only when it equals one of these exactly; a
     * logout that sends another value is confirmed by the End-User first and
     * ends on the completed page. Omitted: no logout of the client is
     * redirected. The memory database keeps it with the client, the SQL and
     * key-value databases in the payload of the client. A client registered
     * through POST /register (dynamic-client-registration) has it as
     * post_logout_redirect_uris in registrationMetadata instead.
     */
    postLogoutRedirectUris?: string[];
  }
}
