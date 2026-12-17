/**
 * What the client registration endpoint answers, and the failure a step
 * answers with a fixed response.
 */

import type { EndpointResponse } from '../../../../endpoints/response.js';

/** What the client registration endpoint answers; respondRegistration() turns it into HTTP. */
export interface RegistrationEndpointResponse {
  status: number;
  body: object | null;
  headers?: Record<string, string>;
}

/** A failure a step answers with a fixed response (a malformed request). */
export class RegistrationEndpointError extends Error {
  constructor(readonly response: RegistrationEndpointResponse) {
    const details = (response.body ?? {}) as { error?: unknown; error_description?: unknown };
    super(String(details.error_description ?? details.error ?? 'client registration endpoint error'));
    this.name = 'RegistrationEndpointError';
  }
}

/**
 * 登録エンドポイントのレスポンスを、キャッシュを禁じたレスポンスの記述にして返す。
 *
 * `Cache-Control: no-store` と `Pragma: no-cache` に加えて、レスポンスのヘッダーを付ける。
 * `body` が `null` のレスポンス（初期アクセストークンを拒否した 401）は、ボディのない記述にする。
 *
 * @spec RFC 7591 §3.2.1
 * @spec RFC 7591 §3.2.2
 */
export function registrationResponseOf(response: RegistrationEndpointResponse): EndpointResponse {
  const headers = { 'Cache-Control': 'no-store', Pragma: 'no-cache', ...response.headers };
  if (response.body === null) {
    return { status: response.status, headers };
  }
  return { status: response.status, body: response.body, headers };
}
