/**
 * OpenID Connect RP-Initiated Logout 1.0, end_session_endpoint
 * — API layer: logic only.
 *
 * This module was generated because the OP was created with
 * `--enable rp-initiated-logout`.
 *
 * The RP sends the user agent to /logout (GET or POST, §2 MUST) to end the OP
 * browser session. A request whose id_token_hint verifies against this OP's
 * keys AND matches the current session's End-User logs out immediately; every
 * other request — no hint, an invalid or expired hint, a client_id that
 * mismatches the hint audience, no session, another user's session — falls to
 * one shared confirmation screen (§2 MUST; §6: an unauthenticated logout link
 * would otherwise be a denial-of-service primitive). The failure reason is
 * never disclosed anywhere: a reason would turn this endpoint into an oracle
 * for session state.
 *
 * A request whose hint is valid but whose post_logout_redirect_uri is not one
 * the client registered (an added query included) is confirmed too: the OP
 * does not redirect to it (§3), and gives the End-User the chance to log out
 * of the OP all the same (§4), ending on the completed screen.
 *
 * When a step ends the session, it hands the ended session to the features
 * (endBrowserSession() of session-end.ts): a logout feature notifies the
 * clients of the session, and may add cookies and front-channel logout URIs
 * to the outcome.
 *
 * Neither step of steps/ builds a Response: each returns an outcome (which
 * screen or redirect comes next, with which cookies), and page.tsx — which
 * owns the GET and POST routes — turns it into HTTP.
 *
 * ## Why the confirmation approve step demands a cookie + token pair
 *
 * The approve POST ends a session, so a forged cross-site POST must not drive
 * it. When the confirmation screen is shown the OP mints a fresh secret and
 * hands it to that one browser twice: in an HttpOnly cookie and in the form's
 * hidden csrf_token. approveLogout() runs only when both come back equal. An
 * attacker can obtain a valid pair in their own browser but cannot plant that
 * cookie into the victim's, so the forged POST fails the comparison — the
 * same model as the device verification binding cookie of the
 * device-authorization-grant feature.
 *
 * The cookie also carries the OP-computed post-logout redirect target, so the
 * confirmation flow never round-trips the id_token_hint (or any redirect
 * parameter) through the HTML page: the only value the form submits back is
 * the csrf_token itself.
 */

/** What a logout step decided; page.tsx turns it into HTTP. */
export type LogoutOutcome =
  /** Forged, replayed or expired confirmation: nothing was deleted (400). */
  | { kind: 'invalid_confirmation' }
  /**
   * Ask first: §2 MUST when no hint shows the current End-User; §3 and §4 when
   * the post_logout_redirect_uri sent is not one the client registered.
   * cookies pairs the HttpOnly secret with the form's csrf_token.
   */
  | { kind: 'confirmation'; csrfToken: string; cookies: string[] }
  /**
   * Logged out; §3: return to the registered post_logout_redirect_uri (state
   * appended). frontchannelLogoutUris: the logout URIs of the clients of the
   * ended session (OIDC Front-Channel Logout 1.0 §3), to open in iframes
   * before returning; empty when there is none.
   */
  | { kind: 'redirect'; location: string; cookies: string[]; frontchannelLogoutUris: string[] }
  /**
   * Logged out; no registered redirect applied, so show the completed screen,
   * with an iframe for each of frontchannelLogoutUris (as for redirect).
   */
  | { kind: 'completed'; cookies: string[]; frontchannelLogoutUris: string[] };

/** One parameter of a logout request, as it was sent: its name and its value. */
export interface EndSessionParameter {
  /** パラメータの名前。 */
  name: string;
  /** パラメータの値。 */
  value: string;
}

/**
 * What GET|POST /logout reads from the request (request.ts of the feature):
 * the cookies of the browser and the parameters of the logout request.
 */
export interface EndSessionRequestInput {
  /** `Cookie` ヘッダーの値。ヘッダーがなければ `null`。 */
  cookie: string | null;
  /**
   * ログアウトのリクエストのパラメータ。
   * GET では、URL のクエリにあるパラメータのすべてを送られた順に入れる（同じ名前が複数あれば、その数だけ入る）。
   * POST では、フォームの本文にある文字列のフィールドを入れる（同じ名前が複数あれば、最後の値だけが入る）。
   */
  parameters: readonly EndSessionParameter[];
}

/** What POST /logout/approve reads from the request (request.ts of the feature). */
export interface LogoutApprovalInput {
  /** `Cookie` ヘッダーの値。ヘッダーがなければ `null`。 */
  cookie: string | null;
  /** フォームの `csrf_token` の値。フォームがこのフィールドを送らなければ空文字列。 */
  csrfToken: string;
}
