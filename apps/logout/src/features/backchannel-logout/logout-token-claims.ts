/**
 * OpenID Connect Back-Channel Logout 1.0 — ログアウトトークンの claim。
 *
 * §2.4 が定めるログアウトトークンの claim の組み立てだけを持つ。
 * ログアウトトークンは logout-token.ts で署名され、delivery.ts で RP に送られる。
 */

/** ログアウトトークンであることを示す `events` のメンバーの名前（Back-Channel Logout 1.0 §2.4）。 */
export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

/** ログアウトトークンの `typ` ヘッダーの値（Back-Channel Logout 1.0 §2.4 が RECOMMENDED とする明示的な型）。 */
export const LOGOUT_TOKEN_TYPE = 'logout+jwt';

/** ログアウトトークンの claim の集合（Back-Channel Logout 1.0 §2.4）。`nonce` は持たない。 */
export interface LogoutTokenClaims {
  /** OP の Issuer Identifier。 */
  iss: string;
  /** ログアウトを知らせるクライアントの `client_id`。 */
  aud: string;
  /** 発行した時刻（秒）。 */
  iat: number;
  /** 有効期限（秒）。 */
  exp: number;
  /** トークンを一意に識別する値。 */
  jti: string;
  /** ログアウトトークンであることを示すイベント。値は空のオブジェクトである。 */
  events: { [BACKCHANNEL_LOGOUT_EVENT]: Record<string, never> };
  /** ログアウトしたエンドユーザーの Subject Identifier。 */
  sub?: string;
  /** 終えたセッションの `sid`。 */
  sid?: string;
}

/**
 * ログアウトトークンの claim の集合を返す。
 *
 * `iss`、`aud`、`iat`、`exp`、`jti`、`events` を必ず入れ、`sub` と `sid` は渡されたものだけを入れる。
 * Back-Channel Logout 1.0 §2.4 は `sub` と `sid` の少なくとも一方を求める（MUST）ので、どちらもなければ `TypeError` を投げる。
 * `nonce` は入れない（同じ節で PROHIBITED）。
 * `events` のメンバーの値は、同じ節が SHOULD とする空のオブジェクトにする。
 *
 * @param options.issuer OP の Issuer Identifier
 * @param options.clientId ログアウトを知らせるクライアントの `client_id`。`aud` になる
 * @param options.subject エンドユーザーの Subject Identifier。`sub` になる
 * @param options.sessionId 終えたセッションの `sid`
 * @param options.issuedAt 発行する時刻（秒）
 * @param options.expiresIn 有効な秒数。`exp` は `issuedAt` にこの値を足した時刻になる
 * @param options.jti トークンを一意に識別する値。呼び出し側が乱数から作る
 * @spec OIDC Back-Channel Logout 1.0 §2.4
 */
export function buildLogoutTokenClaims(options: {
  issuer: string;
  clientId: string;
  subject?: string;
  sessionId?: string;
  issuedAt: number;
  expiresIn: number;
  jti: string;
}): LogoutTokenClaims {
  const { issuer, clientId, subject, sessionId, issuedAt, expiresIn, jti } = options;
  if (subject === undefined && sessionId === undefined) {
    throw new TypeError('A Logout Token needs a sub or a sid claim');
  }
  return {
    iss: issuer,
    aud: clientId,
    iat: issuedAt,
    exp: issuedAt + expiresIn,
    jti,
    events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
    ...(subject === undefined ? {} : { sub: subject }),
    ...(sessionId === undefined ? {} : { sid: sessionId }),
  };
}
