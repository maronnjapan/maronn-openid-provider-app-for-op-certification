/**
 * The backchannel_logout_uri client metadata of Back-Channel Logout 1.0
 * (config.ts): reading it from a client, whether it was configured or
 * registered through POST /register, and the rule of the URIs the OP sends a
 * Logout Token to.
 */
import { validateClientJwksUri, type ClientInfo } from '@maronn-openid-connect/core';
import type { RegisteredClient } from '../../config.js';

/**
 * クライアントが登録した `backchannel_logout_uri` を返す。
 *
 * 設定やデータベースに登録したクライアントは `RegisteredClient` の `backchannelLogoutUri`（`config.ts` が足すメンバー）で、動的クライアント登録のクライアントは `registrationMetadata` の `backchannel_logout_uri` で値を持つ。
 * 両方にあるときは、メンバーの値を使う。
 * 値がないか、文字列でないか、空の文字列のときは `undefined` を返す。
 * 返す URI に送ってよいかは、ここでは確かめない（`isAllowedBackchannelLogoutUri()` が確かめる）。
 *
 * @spec OIDC Back-Channel Logout 1.0 §2.2
 */
export function backchannelLogoutUriOf(client: ClientInfo): string | undefined {
  const { backchannelLogoutUri, registrationMetadata } = client as RegisteredClient & {
    registrationMetadata?: Readonly<Record<string, unknown>>;
  };
  const value: unknown = backchannelLogoutUri ?? registrationMetadata?.['backchannel_logout_uri'];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

/**
 * URI が、OP がログアウトトークンを送ってよい `backchannel_logout_uri` かを返す。
 *
 * クライアントの `jwks_uri` から鍵を取るときと同じ規則（core の `validateClientJwksUri()`）で確かめ、例外を投げなければ `true` を返す。
 * その規則は、絶対 URL であること、フラグメントと userinfo を含まないこと、スキームが `https` であること、ホストが `localhost` やループバック・私設・リンクローカルの IP リテラルでないことを求める。
 * `allowInsecure`（設定の `allowInsecureClientJwksUri`）が `true` なら、`http` と、`localhost` や私設のアドレスも通す。これは手元の開発のための設定である。
 * フラグメントと userinfo は、`allowInsecure` でも通さない。
 * ホストの名前が DNS でどのアドレスに解決されるかは確かめない。
 *
 * 送る先を OP の内側のネットワークへの踏み台にしないための規則で、ログアウトトークンを送る前に `sendLogoutRequest()` が使う。
 * 動的クライアント登録で値を受け付けるときには使わない。登録の後に設定を変えた OP や、設定で書いたクライアントの URI も、送る前に止めるためである。
 *
 * @spec OIDC Back-Channel Logout 1.0 §2.2
 * @spec RFC 8725 §3.10
 */
export function isAllowedBackchannelLogoutUri(uri: string, allowInsecure: boolean): boolean {
  try {
    validateClientJwksUri(uri, { allowInsecure });
    return true;
  } catch {
    return false;
  }
}
