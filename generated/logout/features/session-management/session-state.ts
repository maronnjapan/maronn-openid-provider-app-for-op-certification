/**
 * OpenID Connect Session Management 1.0 — session_state の計算。
 *
 * OP は認可の応答で `session_state` を返し、check_session_iframe は同じ値をブラウザで計算し直して比べる。
 * どちらも同じ式で計算する必要があるので、式をこのモジュールにまとめる。
 */

/**
 * `session_state` を返す。
 *
 * 値は、`client_id`、オリジン、OP のブラウザ状態、ソルトを空白でつないだ文字列の SHA-256 を 16 進数で表し、`.` とソルトを続けたものである。
 * Session Management 1.0 §2 は、Client ID、オリジン、OP のユーザーエージェントの状態をソルト付きで暗号学的にハッシュすることを示し、§3.2 はその計算の例を示している。
 * 値は空白を含んではならない（§2 の MUST NOT）ので、ソルトに空白があれば `TypeError` を投げる。
 *
 * @param options.clientId 応答を受け取るクライアントの `client_id`
 * @param options.origin 応答を受け取るリダイレクト URI のオリジン（`originOf()`）
 * @param options.browserState OP のブラウザ状態。check_session_iframe が読む Cookie と同じ値にする
 * @param options.salt 応答ごとに作るソルト
 * @spec OIDC Session Management 1.0 §2
 * @spec OIDC Session Management 1.0 §3.2
 */
export async function computeSessionState(options: {
  clientId: string;
  origin: string;
  browserState: string;
  salt: string;
}): Promise<string> {
  const { clientId, origin, browserState, salt } = options;
  if (/\s/.test(salt) || salt.includes('.')) {
    throw new TypeError('The salt of a session_state contains no space and no period');
  }
  const input = `${clientId} ${origin} ${browserState} ${salt}`;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex}.${salt}`;
}

/**
 * URI のオリジン（RFC 6454 §4）を返す。
 *
 * `https://rp.example:8443/cb?x=1` なら `https://rp.example:8443` を返し、既定のポートは省く。
 * Session Management 1.0 §2 は、`session_state` のオリジンに、認可の応答のオリジンを RFC 6454 §4 の方法で使えるとしている。
 * 解析できない URI や、`http` と `https` 以外のスキームでは `null` を返す。
 *
 * @param uri リダイレクト URI など、オリジンを求める URI
 * @spec OIDC Session Management 1.0 §2
 */
export function originOf(uri: string): string | null {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  return url.origin;
}
