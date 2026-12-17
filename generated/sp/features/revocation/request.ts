/**
 * The values the revocation endpoint reads from a request, as its steps take them.
 *
 * A mapper only takes the values out of the Web-standard Request: it does not
 * check them, reads no dependency and never throws. The steps check the
 * values (endpoints/revocation/steps/parse-request.ts).
 */
import type { RevocationRequestInput } from './endpoints/revocation/steps/parse-request.js';

/**
 * 失効リクエストから、`Content-Type` と `Authorization` のヘッダーの値と、ボディの文字列を取り出す。
 *
 * ボディは一度だけ読む。
 * 読めなかったときは、ボディを `null` にする。
 */
export async function revocationRequestOf(request: Request): Promise<RevocationRequestInput> {
  return {
    contentType: request.headers.get('Content-Type'),
    authorization: request.headers.get('Authorization'),
    body: await request.text().catch(() => null),
  };
}
