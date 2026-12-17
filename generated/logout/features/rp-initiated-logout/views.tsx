/** @jsxImportSource hono/jsx */
/**
 * The views of the RP-Initiated Logout screens (RP-Initiated Logout 1.0 §2), in
 * hono/jsx.
 *
 * They are members of Views (views.tsx), added below, so the views option of
 * createApp() / applyOidc() can replace them like the login and consent
 * views. A member left out falls back to the default of this file.
 */
import { raw } from 'hono/html';
import type { JSX } from 'hono/jsx/jsx-runtime';
import {
  Layout,
  type Views,
} from '../../views.js';
import { postLogoutRedirectScript } from './redirect-script.js';

export interface LogoutConfirmationPageParams {
  /** CSRF token (must be included as hidden form field of the approve POST) */
  csrfToken: string;
}

/**
 * Parameters of the logged-out page. Deliberately empty: the completed screen
 * shows no End-User or client identifier (whoever sees the screen learns
 * nothing), and its wording never depends on whether anything was actually
 * deleted — varying it would make the page a session-existence oracle.
 */
export interface LogoutCompletedPageParams {}

/**
 * Parameters of the page shown after a logout when clients of the ended
 * session registered a front-channel logout URI (OIDC Front-Channel Logout
 * 1.0 §3). Like the completed screen, it shows no End-User or client
 * identifier.
 */
export interface LogoutNotificationPageParams {
  /** The logout URIs to open, one hidden iframe each, with their iss and sid already added. */
  frontchannelLogoutUris: readonly string[];
  /**
   * The post_logout_redirect_uri (state appended) to go to once the iframes
   * have loaded. Omitted: no redirect applies, so the page says the End-User
   * is logged out, as the completed screen does. The logout endpoint also
   * omits a target whose scheme is a dangerous one such as javascript:
   * (scriptRedirectTargetOf() of redirect-script.ts), so a view may put it
   * into a script or a link as it is.
   */
  redirectTo?: string;
}

declare module '../../views.js' {
  interface Views {
    /** (RP-Initiated Logout 1.0 §2): render the logout confirmation screen */
    logoutConfirmationPage?(params: LogoutConfirmationPageParams): ViewResult;
    /** (RP-Initiated Logout 1.0): render the logged-out screen */
    logoutCompletedPage?(params: LogoutCompletedPageParams): ViewResult;
    /**
     * (OIDC Front-Channel Logout 1.0 §3): render the page that opens the
     * front-channel logout URIs in iframes after a logout, then goes to
     * redirectTo or says the End-User is logged out
     */
    logoutNotificationPage?(params: LogoutNotificationPageParams): ViewResult;
  }
}

// RP-Initiated Logout 1.0 §2 and §4: the wording is fixed for every path into
// this screen (no hint, an invalid or expired hint, another user's session, no
// session at all, a post_logout_redirect_uri the client did not register), so
// the page cannot be used as an oracle for session state or for why the
// request was not logged out at once.
/**
 * ログアウトの確認画面を描画する。
 *
 * OP からログアウトするかを尋ねる決まった文言と、`csrf_token` を `/logout/approve` へ POST するログアウトのボタンを表示する。
 * 文言は、どの経路（ヒントがない、無効なヒントや期限切れのヒント、ほかのユーザーのセッション、セッションがない、送られた `post_logout_redirect_uri` をクライアントが登録していない）でこの画面に来ても同じである。
 * 登録していない `post_logout_redirect_uri` の経路では、ヒントが現在のセッションのエンドユーザーを示していても、この画面を出し（RP-Initiated Logout 1.0 §4 が OP に任せた、ログアウトするかを尋ねる形）、承認の後はリダイレクトせずに完了画面を出す。
 *
 * @spec RP-Initiated Logout 1.0 §2
 * @spec RP-Initiated Logout 1.0 §4
 */
function defaultLogoutConfirmationPage(params: LogoutConfirmationPageParams): JSX.Element {
  return (
    <Layout title="Log out">
      <h1>Log out</h1>
      <p>Do you want to log out of the OpenID Provider?</p>
      <p>If you did not request this, close this page.</p>
      <form method="post" action="/logout/approve">
        <input type="hidden" name="csrf_token" value={params.csrfToken} />
        <button type="submit">Log out</button>
      </form>
    </Layout>
  );
}

/**
 * ログアウトの完了画面を描画する。
 *
 * ログアウトしたことと、ページを閉じてよいことを決まった文言で伝え、エンドユーザーもクライアントも示さない。
 */
function defaultLogoutCompletedPage(_params: LogoutCompletedPageParams): JSX.Element {
  return (
    <Layout title="Logged out">
      <h1>Logged out</h1>
      <p>You have been logged out.</p>
      <p>You can close this page.</p>
    </Layout>
  );
}

/**
 * RP のログアウトの URI を見えない iframe で開く画面を描画する。
 *
 * URI ごとに `hidden` の iframe を一つ置く。
 * `redirectTo` があれば、ウィンドウの `load`（iframe を読み終えた後）か 5 秒後の早いほうで、スクリプトがそこへ移る（`postLogoutRedirectScript()`）。
 * スクリプトが動かないブラウザのために、`noscript` の中に `redirectTo` へのリンクを置く。
 * `redirectTo` がなければ、完了画面と同じ文言を出し、iframe を並べる。
 * URI と `redirectTo` は hono/jsx が属性の値としてエスケープするので、URI の文字で HTML が壊れない。
 * 送信のボタンは置かない。
 *
 * @spec OIDC Front-Channel Logout 1.0 §3
 * @spec RP-Initiated Logout 1.0 §3
 */
function defaultLogoutNotificationPage(params: LogoutNotificationPageParams): JSX.Element {
  const iframes = params.frontchannelLogoutUris.map((uri) => <iframe hidden src={uri}></iframe>);
  if (params.redirectTo === undefined) {
    return (
      <Layout title="Logged out">
        <h1>Logged out</h1>
        <p>You have been logged out.</p>
        <p>You can close this page.</p>
        {iframes}
      </Layout>
    );
  }
  return (
    <Layout title="Logging out">
      <h1>Logging out</h1>
      {iframes}
      <noscript>
        <p><a href={params.redirectTo}>Continue</a></p>
      </noscript>
      {/* postLogoutRedirectScript() はスクリプトの文字列として安全な形に URI をエスケープするので、raw() に渡せる。 */}
      {raw(postLogoutRedirectScript(params.redirectTo))}
    </Layout>
  );
}

/**
 * このリクエストで使うログアウトの画面のビューを返す。
 *
 * 確認画面（`logoutConfirmationPage`）、完了画面（`logoutCompletedPage`）、RP のログアウトの URI を開く画面（`logoutNotificationPage`）のそれぞれについて、アプリが `views` オプションで差し替えたビューがあればそれを、なければ既定のビューを返す。
 * ビューはリクエストコンテキストの `views` から読む。
 */
export function logoutViews(
  c: any,
): Required<Pick<Views, 'logoutConfirmationPage' | 'logoutCompletedPage' | 'logoutNotificationPage'>> {
  const views: Partial<Views> = c.get('views') ?? {};
  return {
    logoutConfirmationPage: views.logoutConfirmationPage ?? defaultLogoutConfirmationPage,
    logoutCompletedPage: views.logoutCompletedPage ?? defaultLogoutCompletedPage,
    logoutNotificationPage: views.logoutNotificationPage ?? defaultLogoutNotificationPage,
  };
}
