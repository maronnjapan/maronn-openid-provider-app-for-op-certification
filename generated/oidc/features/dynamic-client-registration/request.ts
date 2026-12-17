/**
 * The values the client registration endpoint reads from a request, as its
 * steps take them.
 *
 * A mapper only takes the values out of the Web-standard Request: it does not
 * check them, reads no dependency and never throws. The steps check the
 * values (endpoints/register/steps/check-request-headers.ts,
 * endpoints/register/steps/parse-request.ts).
 *
 * The headers and the body have a mapper each, so the handler reads the body
 * only after the step that checks the headers let the request through.
 */
import type { RegistrationRequestHeaders } from './endpoints/register/steps/check-request-headers.js';

/**
 * 登録リクエストから、`Authorization`、`Content-Type`、`Content-Length` のヘッダーの値を取り出す。
 *
 * ボディは読まない。
 */
export function registrationRequestHeadersOf(request: Request): RegistrationRequestHeaders {
  return {
    authorization: request.headers.get('Authorization'),
    contentType: request.headers.get('Content-Type'),
    contentLength: request.headers.get('Content-Length'),
  };
}

/**
 * 登録リクエストのボディの文字列を読んで返す。
 *
 * ボディは一度だけ読む。
 * 読めなかったときは `null` を返す。
 */
export async function registrationRequestBodyOf(request: Request): Promise<string | null> {
  return request.text().catch(() => null);
}
