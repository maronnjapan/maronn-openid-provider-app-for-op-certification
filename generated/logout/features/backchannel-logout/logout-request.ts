/**
 * OpenID Connect Back-Channel Logout 1.0 — ログアウトリクエストの本文と、RP の応答の判定。
 *
 * §2.5 が定めるリクエストの本文の組み立てと、§2.8 が定める成功の応答の判定だけを持つ。
 * リクエストは delivery.ts から RP に送られる。
 */

/**
 * Back-Channel Logout Request の本文を返す。
 *
 * `application/x-www-form-urlencoded` で送る本文で、`logout_token` パラメーターにログアウトトークンを入れる（Back-Channel Logout 1.0 §2.5）。
 *
 * @param logoutToken 署名したログアウトトークン
 * @spec OIDC Back-Channel Logout 1.0 §2.5
 */
export function buildLogoutRequestBody(logoutToken: string): string {
  return new URLSearchParams({ logout_token: logoutToken }).toString();
}

/**
 * RP の応答の状態コードが、ログアウトの成功を示すかを返す。
 *
 * Back-Channel Logout 1.0 §2.8 は、成功した RP に 200 を求め、本文のない 200 の代わりに 204 を返すフレームワークがあるので、OP は 204 も成功として扱うべきだとしている。
 *
 * @param status RP の応答の状態コード
 * @spec OIDC Back-Channel Logout 1.0 §2.8
 */
export function isSuccessfulLogoutResponse(status: number): boolean {
  return status === 200 || status === 204;
}
