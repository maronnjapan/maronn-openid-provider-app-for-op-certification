/**
 * The values the UserInfo endpoint reads from a request, as its steps take
 * them.
 *
 * A mapper only takes the values out of the Web-standard Request: it does not
 * check them, reads no dependency and never throws. The steps check the
 * values (steps/parse-access-token.ts).
 */
import type { UserInfoRequestInput } from './steps/parse-access-token.js';

/**
 * UserInfo リクエストから、メソッド、`Authorization` と `Content-Type` のヘッダーの値、ボディの文字列を取り出す。
 *
 * ボディは一度だけ読む。
 * 読めなかったときは、ボディを `null` にする。
 */
export async function userInfoRequestOf(request: Request): Promise<UserInfoRequestInput> {
  return {
    method: request.method,
    authorization: request.headers.get('Authorization'),
    contentType: request.headers.get('Content-Type'),
    body: await request.text().catch(() => null),
  };
}
