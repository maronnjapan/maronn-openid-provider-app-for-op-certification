import type { ProviderDependencies } from '../../../../../dependencies.js';
import { RegistrationEndpointError } from '../response.js';
import { step } from '../../../../../endpoints/step.js';

export const meta = step({
  id: 'check-request-headers',
  endpoint: 'register',
  feature: 'dynamic-client-registration',
  kind: 'validate',
  label: 'メディアタイプと本文の大きさを確かめる',
  spec: 'RFC 7591 §3.1',
  function: 'checkRegistrationRequestHeaders',
  consumes: ['request'],
  produces: [],
  removable: false,
});

/** 登録リクエストから取り出した、まだ検証していないヘッダーの値（`registrationRequestHeadersOf()`、request.ts）。 */
export interface RegistrationRequestHeaders {
  /** `Authorization` ヘッダーの値。無ければ `null`。 */
  authorization: string | null;
  /** `Content-Type` ヘッダーの値。無ければ `null`。 */
  contentType: string | null;
  /** `Content-Length` ヘッダーの値。無ければ `null`。 */
  contentLength: string | null;
}

/**
 * メディアタイプが `application/json` なら true を返す。
 *
 * `Content-Type` の値の `;` より前の部分を小文字にして比べるので、`charset` などのパラメータが付いていても true を返す。
 * 登録リクエストのボディは `application/json` でなければならない（RFC 7591 §3.1）。
 *
 * @spec RFC 7591 §3.1
 */
function isJson(contentType: string): boolean {
  const [mediaType = ''] = contentType.toLowerCase().split(';');
  return mediaType.trim() === 'application/json';
}

/**
 * 登録リクエストのメディアタイプと、`Content-Length` が宣言するボディの大きさを確かめる。
 *
 * 登録リクエストのボディは `application/json` でなければならない（RFC 7591 §3.1）。
 * `charset` などのパラメータは付いていてもよい。
 * メディアタイプを限ると、CORS のプリフライトなしで送れる別オリジンの `text/plain` のフォーム送信で、JSON の形をしたボディを作られることも防げる。
 *
 * `Content-Length` が `maxRegistrationBodyBytes` より大きい値を宣言していれば拒否する。
 * ハンドラはこのステップの後でボディを読むので、ここで拒否したリクエストのボディは読まず、大きすぎるリクエストをメモリに読み込まずに済む。
 * ヘッダーの値は偽れるので、最終的な判定は、ボディそのものの UTF-8 のバイト数で次のステップ（`parseRegistrationRequest()`）が行う。
 *
 * @spec RFC 7591 §3.1
 * @throws {RegistrationEndpointError} 400 の `invalid_client_metadata`: `Content-Type` が `application/json` でないとき、または `Content-Length` が上限を超えるとき
 */
export function checkRegistrationRequestHeaders(
  deps: Pick<ProviderDependencies, 'dynamicClientRegistrationConfig'>,
  input: Pick<RegistrationRequestHeaders, 'contentType' | 'contentLength'>,
): void {
  if (!isJson(input.contentType ?? '')) {
    throw new RegistrationEndpointError({
      status: 400,
      body: { error: 'invalid_client_metadata', error_description: 'registration requests must use application/json' },
    });
  }
  const config = deps.dynamicClientRegistrationConfig;
  const declaredLength = Number(input.contentLength ?? '0');
  if (Number.isFinite(declaredLength) && declaredLength > config.maxRegistrationBodyBytes) {
    throw new RegistrationEndpointError({
      status: 400,
      body: { error: 'invalid_client_metadata', error_description: 'request body must not exceed the configured maximum size' },
    });
  }
}
