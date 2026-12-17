import { buildClearedLogoutConfirmationCookie, parseLogoutConfirmation } from '../../../cookies.js';
import { buildClearedSessionCookie, parseSessionId } from '../../../../../cookies.js';
import type { LogoutApprovalInput, LogoutOutcome } from '../outcome.js';
import { step } from '../../../../../endpoints/step.js';
import { endBrowserSession } from '../../../../../session-end.js';
import type { ProviderDependencies } from '../../../../../dependencies.js';

export const meta = step({
  id: 'approve-logout',
  endpoint: 'logout',
  feature: 'rp-initiated-logout',
  kind: 'persist',
  label: '確認済み: セッションを終える',
  spec: 'RP-Initiated Logout 1.0 §2',
  function: 'approveLogout',
  consumes: ['input', 'confirmation'],
  produces: [],
  removable: false,
});

/**
 * 確認画面の承認を検証し、セッションを削除する。
 *
 * `POST /logout/approve` の処理である。
 * `Cookie` ヘッダーの値とフォームの `csrf_token` は `input` から、セッションのストアは依存（`deps`）から受け取る。
 * 確認画面を見たブラウザからの承認だけを受け付けるため、確認の Cookie（`HttpOnly`）のシークレットとフォームの `csrf_token` が一致することを確かめ、どちらか一方だけでは受け付けない。
 * 一致しなければ、何も削除せずに `invalid_confirmation` を返す。
 *
 * 一致すれば OP のセッションを削除して機能に渡し（`endBrowserSession()`）、セッションの Cookie と確認の Cookie を消す Cookie と機能が返した Cookie を付けて、リダイレクト先があれば `redirect`、なければ `completed` を返す。
 * どちらにも、機能が返したフロントチャネルのログアウトの URI（`frontchannelLogoutUris`）を入れる。
 * リダイレクト先は、確認画面を出したときに決めて確認の Cookie に入れた値で、フォームからは受け取らない（RP-Initiated Logout 1.0 §3）。
 * セッションがすでになくても、ある場合と同じ結果を返す。
 * ただし、機能はセッションがあったときだけ呼ぶので、フロントチャネルのログアウトの URI と機能の Cookie は、セッションがあったときだけ入る。
 *
 * @spec RP-Initiated Logout 1.0 §2
 * @spec RP-Initiated Logout 1.0 §3
 */
export async function approveLogout(
  deps: Pick<
    ProviderDependencies,
    'browserSessionStore' | 'config' | 'clientResolver' | 'idTokenSigningKeys' | 'outboundFetch'
  >,
  input: LogoutApprovalInput,
): Promise<LogoutOutcome> {
  const csrfToken = input.csrfToken;

  const confirmation = parseLogoutConfirmation(input.cookie);
  if (confirmation === null || csrfToken === '' || confirmation.csrfSecret !== csrfToken) {
    // 偽造された、リプレイされた、または期限切れの確認なので、何も削除しない。
    return { kind: 'invalid_confirmation' };
  }

  // エンドユーザーが明示的に承認したので、OP はログアウトしなければならない（RP-Initiated Logout 1.0 §2 の MUST）。
  // セッションがすでにないときは削除するものがないが、結果の種類と Cookie はセッションがあるときと変えない。
  // 結果を変えると、確認の手順からセッションがあったかどうかが分かってしまうためである。
  // 機能が足すもの（フロントチャネルのログアウトの URI など）は、セッションがあったときだけ入る。
  // 確認の Cookie とフォームの組を持てるのはこのブラウザだけなので、その違いを見られるのは、そのセッションを持っていたブラウザだけである。
  const ended = await endBrowserSession(deps, parseSessionId(input.cookie));
  const cookies = [buildClearedSessionCookie(), buildClearedLogoutConfirmationCookie(), ...ended.cookies];
  if (confirmation.redirectTo !== null) {
    return { kind: 'redirect', location: confirmation.redirectTo, cookies, frontchannelLogoutUris: ended.frontchannelLogoutUris };
  }
  return { kind: 'completed', cookies, frontchannelLogoutUris: ended.frontchannelLogoutUris };
}
