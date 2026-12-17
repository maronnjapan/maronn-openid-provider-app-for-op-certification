/**
 * The check_session_iframe of OpenID Connect Session Management 1.0 (§3.2),
 * screen routing layer.
 *
 * GET /session/check is the page an RP embeds in a hidden iframe; its script
 * asks GET /session/check/origin whether a message came from the origin of a
 * redirect_uri of the client. What to answer is the steps of steps/
 * (renderCheckSessionPage() and checkMessageOrigin(), one box each of
 * `maronn-oidc graph --detail steps --endpoint check-session`); this file
 * only hands them the dependencies and the values of the request (the mapper
 * of ../../request.ts) and turns their answer into HTTP. Neither answer may be
 * stored (Cache-Control: no-store), and the page sets no header that keeps
 * another site from framing it (X-Frame-Options, CSP frame-ancestors).
 */
import { Hono } from 'hono';
import { dependenciesOf } from '../../../../endpoints/handler.js';
import { originCheckInputOf } from '../../request.js';
import { checkMessageOrigin } from './steps/check-message-origin.js';
import { renderCheckSessionPage } from './steps/render-check-session-page.js';

export const checkSessionPage = new Hono<{ Variables: Record<string, any> }>();

/**
 * check_session_iframe のページを、保存を禁じるヘッダーを付けて返す。
 *
 * どのサイトのページにも埋め込めるように、`X-Frame-Options` も CSP の `frame-ancestors` も付けない。
 *
 * @spec OpenID Connect Session Management 1.0 §3.2
 */
function handleCheckSessionPage(c: any): Response {
  c.header('Content-Type', 'text/html; charset=utf-8');
  c.header('Cache-Control', 'no-store');
  return c.body(renderCheckSessionPage());
}

/**
 * メッセージの送り主のオリジンがクライアントの redirect_uri のオリジンなら 204 を、そうでなければ 403 を返す。
 *
 * クライアントの redirect_uri が変わったときに古い答えを使わせないように、保存を禁じるヘッダーを付ける。
 *
 * @spec OpenID Connect Session Management 1.0 §3.2
 */
async function handleOriginCheck(c: any): Promise<Response> {
  const expected = await checkMessageOrigin(dependenciesOf(c), originCheckInputOf(c.req.raw));
  c.header('Cache-Control', 'no-store');
  return c.body(null, expected ? 204 : 403);
}

checkSessionPage.get('/', handleCheckSessionPage);
checkSessionPage.get('/origin', handleOriginCheck);
