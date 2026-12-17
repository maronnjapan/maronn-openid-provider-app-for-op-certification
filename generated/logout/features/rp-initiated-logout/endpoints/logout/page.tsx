/** @jsxImportSource hono/jsx */
/**
 * RP-Initiated Logout screens (RP-Initiated Logout 1.0 §2), screen routing
 * layer.
 *
 * The RP sends the user agent to GET|POST /logout; the browser then sees one
 * of three things: the confirmation screen, the logged-out screen, or a
 * redirect to the RP's registered post_logout_redirect_uri. When the clients
 * of the ended session registered front-channel logout URIs (OIDC
 * Front-Channel Logout 1.0 §3), the last two become a page that opens them in
 * hidden iframes, and then goes to the redirect target by script or says the
 * End-User is logged out. Deciding which —
 * verifying id_token_hint, matching the session, resolving the redirect — is
 * the steps of steps/, processEndSessionRequest() and approveLogout() (one box
 * each of `maronn-oidc graph --detail steps --endpoint logout`); this file only
 * hands them the dependencies and the values of the request (the mappers of
 * ../../request.ts) and
 * turns their outcome into HTTP, with the cookies the outcome carries. To
 * customize the logout UI, edit this file or the views in ../../views.tsx; the
 * steps never have to change. The confirmation form must keep
 * posting csrf_token to /logout/approve: it is paired with the HttpOnly cookie
 * the logic mints.
 */
import { Hono } from 'hono';
import { dependenciesOf } from '../../../../endpoints/handler.js';
import { renderErrorPage } from '../../../../pages/errors.js';
import { redirectWithCookies, withCookies } from '../../../../pages/respond.js';
import { renderView } from '../../../../views.js';
import { scriptRedirectTargetOf } from '../../redirect-script.js';
import { endSessionFormRequestOf, endSessionQueryRequestOf, logoutApprovalOf } from '../../request.js';
import {
  logoutViews,
  type LogoutCompletedPageParams,
  type LogoutConfirmationPageParams,
  type LogoutNotificationPageParams,
} from '../../views.js';
import type { LogoutOutcome } from './outcome.js';
import { approveLogout } from './steps/approve-logout.js';
import { processEndSessionRequest } from './steps/process-end-session-request.js';

export const logoutPage = new Hono<{ Variables: Record<string, any> }>();

/**
 * ログアウトの確認画面の HTML を返す。
 *
 * 現在のセッションのエンドユーザーを示す有効な `id_token_hint` がないときに出す画面で、そのときの確認は必須である（RP-Initiated Logout 1.0 §2 の MUST）。
 * 送られた `post_logout_redirect_uri` をクライアントが登録していないときは、ヒントが現在のセッションのエンドユーザーを示していても、この画面を出す（RP-Initiated Logout 1.0 §4 が OP に任せた、ログアウトするかを尋ねる形）。
 * この経路では、承認の後はリダイレクトせずに完了画面を出す。
 * ビューは `logoutViews()` で選ぶので、アプリが差し替えたビューがあればそれを使う。
 */
export function renderLogoutConfirmationPage(
  c: any,
  params: LogoutConfirmationPageParams,
): Response {
  const views = logoutViews(c);
  return renderView(<views.logoutConfirmationPage {...params} />);
}

/**
 * ログアウトの完了画面の HTML を返す。
 *
 * ビューは `logoutViews()` で選ぶので、アプリが差し替えたビューがあればそれを使う。
 */
export function renderLogoutCompletedPage(c: any, params: LogoutCompletedPageParams): Response {
  const views = logoutViews(c);
  return renderView(<views.logoutCompletedPage {...params} />);
}

/**
 * RP のログアウトの URI を iframe で開く画面の HTML を返す。
 *
 * 終えたセッションのクライアントが、フロントチャネルのログアウトの URI を登録していたときに、リダイレクトや完了画面の代わりに出す画面である（OIDC Front-Channel Logout 1.0 §3）。
 * ビューは `logoutViews()` で選ぶので、アプリが差し替えたビューがあればそれを使う。
 *
 * レスポンスには `Referrer-Policy: no-referrer` を付ける。
 * この画面の URL は `/logout?id_token_hint=...` のことがあり、ブラウザの既定のポリシーによっては、iframe で開くほかの RP の URI や戻り先へ、その URL が `Referer` で送られてしまう。
 * ヘッダーで付けるので、アプリが差し替えたビューでも送られない。
 *
 * @spec OIDC Front-Channel Logout 1.0 §3
 */
export function renderLogoutNotificationPage(c: any, params: LogoutNotificationPageParams): Response {
  const views = logoutViews(c);
  return renderView(<views.logoutNotificationPage {...params} />, {
    headers: { 'Referrer-Policy': 'no-referrer' },
  });
}

/**
 * ログアウトの結果を HTTP レスポンスにして返す。
 *
 * 結果の種類ごとに、次のように応答する。
 * - `invalid_confirmation`: OP のエラーページを 400 で返す。
 * - `confirmation`: 確認画面を、結果の Cookie を付けて返す。
 * - `redirect`: 結果の `location` へ、結果の Cookie を付けて 302 でリダイレクトする。
 * - `completed`: 完了画面を、結果の Cookie を付けて返す。
 *
 * `redirect` と `completed` の結果にフロントチャネルのログアウトの URI があるときは、代わりに、その URI を iframe で開く画面を、結果の Cookie を付けて 200 で返す。
 * `redirect` なら、その画面がスクリプトで `location` へ移る。
 * ただし、`location` のスキームが `javascript:` などの危険なものなら、画面は `location` へ移らず、完了画面と同じ文言を出す（`scriptRedirectTargetOf()`）。
 */
function respond(c: any, outcome: LogoutOutcome): Response {
  if (outcome.kind === 'invalid_confirmation') {
    // 偽造された、リプレイされた、または期限切れの確認であり、何も削除していない。
    // ブラウザに見せる画面なので、OAuth のエラーの JSON ではなくエラーページで応答する。
    return renderErrorPage(c, { error: 'Invalid logout confirmation', statusCode: 400 });
  }
  if (outcome.kind === 'confirmation') {
    return withCookies(
      renderLogoutConfirmationPage(c, { csrfToken: outcome.csrfToken }),
      outcome.cookies,
    );
  }
  if (outcome.kind === 'redirect') {
    if (outcome.frontchannelLogoutUris.length > 0) {
      // RP のログアウトの URI を iframe で開き、読み終えてから戻す（RP-Initiated Logout 1.0 §3 は、RP に知らせ終えてから戻すとしている）。
      // 302 で戻すと、ブラウザは iframe を読み込まないまま RP へ移る。
      // 危険なスキームの戻り先は、スクリプトとリンクに置かない（OP のオリジンでスクリプトが動くため）。
      return withCookies(
        renderLogoutNotificationPage(c, {
          frontchannelLogoutUris: outcome.frontchannelLogoutUris,
          redirectTo: scriptRedirectTargetOf(outcome.location),
        }),
        outcome.cookies,
      );
    }
    // 登録済みの `post_logout_redirect_uri` へリダイレクトする（RP-Initiated Logout 1.0 §3）。
    // `state` はすでに付いている。
    return redirectWithCookies(outcome.location, outcome.cookies);
  }
  if (outcome.frontchannelLogoutUris.length > 0) {
    return withCookies(
      renderLogoutNotificationPage(c, { frontchannelLogoutUris: outcome.frontchannelLogoutUris }),
      outcome.cookies,
    );
  }
  return withCookies(renderLogoutCompletedPage(c, {}), outcome.cookies);
}

/** end_session_endpoint - GET (§2: the OP MUST support GET and POST). */
logoutPage.get('/', async (c) =>
  respond(c, await processEndSessionRequest(dependenciesOf(c), endSessionQueryRequestOf(c.req.raw))),
);

/** end_session_endpoint - POST, application/x-www-form-urlencoded body (§2). */
logoutPage.post('/', async (c) =>
  respond(c, await processEndSessionRequest(dependenciesOf(c), await endSessionFormRequestOf(c.req.raw))),
);

/** Confirmation approve - POST */
logoutPage.post('/approve', async (c) =>
  respond(c, await approveLogout(dependenciesOf(c), await logoutApprovalOf(c.req.raw))),
);
