import type { IntrospectionEndpointResponse } from '../response.js';
import { step } from '../../../../../endpoints/step.js';
import type { EndpointResponse } from '../../../../../endpoints/response.js';

export const meta = step({
  id: 'respond',
  endpoint: 'introspection',
  feature: 'introspection',
  kind: 'respond',
  label: '応答する（no-store）',
  spec: 'RFC 7662 §2.2',
  function: 'respondIntrospection',
  consumes: ['introspection'],
  produces: [],
  removable: false,
});

/**
 * レスポンスを、キャッシュさせずに返す。
 *
 * `Cache-Control: no-store` と `Pragma: no-cache` と、レスポンスに指定されたヘッダーを付ける（RFC 7662 §2.2）。
 * `text` があればそれをそのままボディにして返し（RFC 9701 の署名付き JWT）、なければ `body` を JSON にして返す。
 *
 * @spec RFC 7662 §2.2
 */
export function respondIntrospection(response: IntrospectionEndpointResponse): EndpointResponse {
  const headers = { 'Cache-Control': 'no-store', Pragma: 'no-cache', ...response.headers };
  if (response.text !== undefined) {
    return { status: response.status, text: response.text, headers };
  }
  return { status: response.status, body: response.body ?? {}, headers };
}
