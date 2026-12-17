/**
 * OpenID Connect Front-Channel Logout 1.0 — iframe に描くログアウトの URI。
 */

/**
 * OP が iframe の `src` に描く、RP のログアウトの URI を返す。
 *
 * `issuer` と `sessionId` を渡したときは、登録された URI のクエリを残したまま、`iss` と `sid` のクエリパラメーターを足す。
 * Front-Channel Logout 1.0 §2 は、OP がこの二つを付けてよく（MAY）、どちらかを付けるなら両方を付けなければならない（MUST）としている。
 * 片方だけを渡したときは `TypeError` を投げる。
 * どちらも渡さなければ、登録された URI をそのまま返す。
 *
 * @param options.logoutUri クライアントが登録した `frontchannel_logout_uri`
 * @param options.issuer OP の Issuer Identifier。`iss` になる
 * @param options.sessionId 終えたセッションの `sid`
 * @spec OIDC Front-Channel Logout 1.0 §2
 */
export function buildFrontChannelLogoutUri(options: {
  logoutUri: string;
  issuer?: string;
  sessionId?: string;
}): string {
  const { logoutUri, issuer, sessionId } = options;
  if (issuer === undefined && sessionId === undefined) {
    return logoutUri;
  }
  if (issuer === undefined || sessionId === undefined) {
    throw new TypeError('A front-channel logout URI carries both iss and sid, or neither');
  }
  const url = new URL(logoutUri);
  url.searchParams.append('iss', issuer);
  url.searchParams.append('sid', sessionId);
  return url.toString();
}

/**
 * `frontchannel_logout_uri` として登録できる値かを返す。
 *
 * Front-Channel Logout 1.0 §2 が定める次の条件をすべて満たすときだけ `true` を返す。
 * - 絶対 URI で、フラグメントを含まない。
 * - スキーム、ホスト、ポートが、登録されたリダイレクト URI のどれかと同じである。
 * - スキームは `https` である。`http` は、機密クライアントで、かつ OP が `http` を許すとき（`allowHttp`）だけ認める。
 *
 * @param logoutUri 登録しようとする `frontchannel_logout_uri`
 * @param options.redirectUris クライアントが登録したリダイレクト URI
 * @param options.allowHttp `http` のスキームを認めるか。機密クライアントで、OP が許すときだけ `true` にする
 * @spec OIDC Front-Channel Logout 1.0 §2
 */
export function isRegistrableFrontChannelLogoutUri(
  logoutUri: string,
  options: { redirectUris: readonly string[]; allowHttp: boolean },
): boolean {
  let url: URL;
  try {
    url = new URL(logoutUri);
  } catch {
    return false;
  }
  if (logoutUri.includes('#')) return false;
  if (url.protocol !== 'https:' && !(options.allowHttp && url.protocol === 'http:')) return false;
  return options.redirectUris.some((redirectUri) => {
    try {
      return new URL(redirectUri).origin === url.origin;
    } catch {
      return false;
    }
  });
}
