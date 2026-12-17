import {
  parseClientRegistrationBody,
  type ParsedClientRegistration,
} from '../../../registration-request.js';
import type { ProviderDependencies } from '../../../../../dependencies.js';
import { step } from '../../../../../endpoints/step.js';

export const meta = step({
  id: 'parse-request',
  endpoint: 'register',
  feature: 'dynamic-client-registration',
  kind: 'parse',
  label: 'JSON のメタデータを読み取る',
  spec: 'RFC 7591 §3.1',
  function: 'parseRegistrationRequest',
  consumes: ['request'],
  produces: ['registration'],
  removable: false,
});

/**
 * JSON のボディからメタデータを読み取って返す。
 *
 * `body` は、ハンドラがリクエストから読んだボディの文字列である（`registrationRequestBodyOf()`、request.ts）。
 * メディアタイプと、`Content-Length` が宣言する大きさは、ボディを読む前のステップ（`checkRegistrationRequestHeaders()`）が確かめている。
 * `Content-Length` の値は偽れるので、最終的な判定は、ボディそのものの UTF-8 のバイト数で `parseClientRegistrationBody()` が行う。
 * `parseClientRegistrationBody()` は JSON の形も確かめ、`software_statement`（RFC 7591 §2.3）をそれ以外のメタデータから分けて返す。
 *
 * @spec RFC 7591 §3.1
 * @throws {ClientRegistrationError} `invalid_client_metadata`: ボディが上限のバイト数を超えるとき、JSON として読めないとき、JSON のオブジェクトでないとき
 * @throws {ClientRegistrationError} `invalid_software_statement`: `software_statement` が文字列でないとき
 * @throws {Error} ボディを読めなかったとき（500 の `server_error` で応答する）
 */
export function parseRegistrationRequest(
  deps: Pick<ProviderDependencies, 'dynamicClientRegistrationConfig'>,
  body: string | null,
): ParsedClientRegistration {
  if (body === null) throw new Error('The body of the registration request could not be read');
  const config = deps.dynamicClientRegistrationConfig;
  return parseClientRegistrationBody(body, { maxBodyBytes: config.maxRegistrationBodyBytes });
}
