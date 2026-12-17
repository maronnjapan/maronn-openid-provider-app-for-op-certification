/**
 * The values the authorization steps read from a request (the mappers of the
 * authorization endpoint). They only take values out: checking them is the
 * steps' work.
 */
import type { ProviderEdge } from '../../edge.js';
import type { SessionRequestInput } from '../../session.js';
import type { RawAuthorizationRequest } from './steps/parse-request.js';

/**
 * 認可リクエストから、解析に使う値を取り出して返す。
 *
 * 取り出すのは、メソッド、`Content-Type` ヘッダーの値、URL のクエリ文字列、`POST` の本文である。
 * 本文は `POST` のときだけ、一度だけ文字列で読む。
 * 重複したパラメータを解析のステップが見つけられるよう、フォームとしては解析しない。
 * 本文を読めないときは `null` にする。
 */
export async function rawAuthorizationRequestOf(request: Request): Promise<RawAuthorizationRequest> {
  return {
    method: request.method,
    contentType: request.headers.get('Content-Type'),
    query: new URL(request.url).search,
    body: request.method === 'POST' ? await request.text().catch(() => null) : null,
  };
}

/**
 * 認可リクエストから、セッションのリゾルバが読む値を取り出して返す。
 *
 * 取り出すのは、`Cookie` ヘッダーの値と、アプリが `SessionRequestInput`（session.ts）に足した値である。
 * アプリが足した値は、`createApp()` / `applyOidc()` の `customSessionRequestInputOf` で取り出す（`edge.customSessionRequestInputOf`）。
 * `Cookie` ヘッダーの値は、その関数が返した値より後に入れるので、必ずリクエストのものになる。
 */
export function sessionRequestInputOf(request: Request, edge: ProviderEdge): SessionRequestInput {
  return { ...edge.customSessionRequestInputOf(request), cookie: request.headers.get('Cookie') };
}
