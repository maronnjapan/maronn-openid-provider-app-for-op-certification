import { step } from '../../../../../endpoints/step.js';
import { CHECK_SESSION_PAGE_HTML } from '../../../check-session-iframe.js';

export const meta = step({
  id: 'render-check-session-page',
  endpoint: 'check-session',
  feature: 'session-management',
  kind: 'transform',
  label: 'check_session_iframe のページを返す',
  spec: 'OpenID Connect Session Management 1.0 §3.2',
  function: 'renderCheckSessionPage',
  consumes: [],
  produces: ['page'],
  removable: false,
});

/**
 * check_session_iframe のページの HTML を返す。
 *
 * RP は、このページを見えない iframe で埋め込み、`client_id` と `session_state` を空白でつないだ文字列を `postMessage` で送る。
 * ページのスクリプト（`check-session-iframe.ts`）は、ブラウザ状態の Cookie から `session_state` を計算し直し、`changed` か `unchanged` を、送り主のオリジンにだけ返す。
 * 形の正しくないメッセージ、クライアントの redirect_uri のオリジンでない送り主、読めない Cookie には `error` を返す。
 * どのクライアントのメッセージが届くかはページを返すときには分からないので、ページはどの OP でも同じである。
 *
 * @spec OpenID Connect Session Management 1.0 §3.2
 * @spec OpenID Connect Session Management 1.0 §3.3
 */
export function renderCheckSessionPage(): string {
  return CHECK_SESSION_PAGE_HTML;
}
