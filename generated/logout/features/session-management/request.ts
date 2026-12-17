/**
 * The values the steps of the check_session_iframe read from a request (the
 * mappers of the session-management feature). They only take values out:
 * checking them is the steps' work.
 */
import type { OriginCheckInput } from './endpoints/check-session/steps/check-message-origin.js';

/**
 * GET `/session/check/origin` のリクエストから、確かめる `client_id` とオリジンを取り出して返す。
 *
 * 取り出すのは、URL のクエリの `client_id` と `origin` である。
 * 同じ名前のパラメータが複数あれば最初の値を使い、無ければ `null` にする。
 */
export function originCheckInputOf(request: Request): OriginCheckInput {
  const query = new URL(request.url).searchParams;
  return { clientId: query.get('client_id'), origin: query.get('origin') };
}
