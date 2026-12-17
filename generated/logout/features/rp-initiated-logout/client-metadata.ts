/**
 * Reading the client metadata of RP-Initiated Logout 1.0 (config.ts) from a
 * client, whether it was configured or registered through POST /register.
 */
import type { ClientInfo } from '@maronn-openid-connect/core';
import type { RegisteredClient } from '../../config.js';

/**
 * クライアントが登録した `post_logout_redirect_uris` を返す。
 *
 * 設定やデータベースに登録したクライアントは `RegisteredClient` の `postLogoutRedirectUris`（`config.ts` が足すメンバー）で、動的クライアント登録のクライアントは `registrationMetadata` の `post_logout_redirect_uris` で値を持つ。
 * 両方にあるときは、メンバーの値を使う。
 * 値が配列でなければ空の配列を返し、配列の中の文字列でない要素は返さない。
 *
 * @spec RP-Initiated Logout 1.0 §3.1
 */
export function postLogoutRedirectUrisOf(client: ClientInfo): readonly string[] {
  const { postLogoutRedirectUris, registrationMetadata } = client as RegisteredClient & {
    registrationMetadata?: Readonly<Record<string, unknown>>;
  };
  const value: unknown = postLogoutRedirectUris ?? registrationMetadata?.['post_logout_redirect_uris'];
  return Array.isArray(value) ? value.filter((uri): uri is string => typeof uri === 'string') : [];
}
