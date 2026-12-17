import { IntrospectionEndpointError } from '../response.js';
import { step } from '../../../../../endpoints/step.js';

export const meta = step({
  id: 'parse-request',
  endpoint: 'introspection',
  feature: 'introspection',
  kind: 'parse',
  label: 'イントロスペクションリクエストを解析する',
  spec: 'RFC 7662 §2.1',
  function: 'parseIntrospectionRequest',
  consumes: ['request'],
  produces: ['params', 'authorization'],
  removable: false,
});

/**
 * `Content-Type` がフォームの形式なら true を返す。
 *
 * 値を小文字にし、最初の `;` より前（メディアタイプ）が `application/x-www-form-urlencoded` と一致するかを見るので、大文字と小文字の違いと、`charset` などのパラメータは無視する。
 */
function isFormUrlEncoded(contentType: string): boolean {
  return contentType.toLowerCase().split(';')[0]?.trim() === 'application/x-www-form-urlencoded';
}

/** イントロスペクションリクエストから取り出した、まだ検証していない値（`introspectionRequestOf()`、request.ts）。 */
export interface IntrospectionRequestInput {
  /** `Content-Type` ヘッダーの値。無ければ `null`。 */
  contentType: string | null;
  /** `Authorization` ヘッダーの値。無ければ `null`。 */
  authorization: string | null;
  /** ボディの文字列。読めなかったときは `null`。 */
  body: string | null;
}

/**
 * ボディと `Authorization` ヘッダーを読み取って返す。
 *
 * ボディはフォームの形式（`application/x-www-form-urlencoded`）として読み、パラメータの名前と値の組にして返す。
 * 同じパラメータが繰り返されていたときは、最後の値を使う。
 * `Authorization` ヘッダーがなければ、空文字列を返す。
 * ボディが `application/x-www-form-urlencoded` でなければ、`IntrospectionEndpointError`（400、`invalid_request`）を投げる（RFC 7662 §2.1）。
 *
 * @spec RFC 7662 §2.1
 * @throws {Error} ボディを読めなかったとき（500 の `server_error` で応答する）
 */
export function parseIntrospectionRequest(input: IntrospectionRequestInput): { params: Record<string, string>; authorization: string } {
  if (!isFormUrlEncoded(input.contentType ?? '')) {
    throw new IntrospectionEndpointError({
      status: 400,
      body: { error: 'invalid_request', error_description: 'Content-Type must be application/x-www-form-urlencoded' },
    });
  }
  if (input.body === null) throw new Error('The body of the introspection request could not be read');
  const body = Object.fromEntries(new URLSearchParams(input.body));
  const authorization = input.authorization ?? '';
  const params = Object.fromEntries(
    Object.entries(body).map(([k, v]) => [k, String(v)]),
  );
  return { params, authorization };
}
