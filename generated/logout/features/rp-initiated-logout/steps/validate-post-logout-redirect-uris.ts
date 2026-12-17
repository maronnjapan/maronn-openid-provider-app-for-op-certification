import { validateRegisteredRedirectUris } from '@maronn-openid-connect/core';
import { step } from '../../../endpoints/step.js';
import type { EndpointResponse } from '../../../endpoints/response.js';

export const meta = step({
  id: 'validate-post-logout-redirect-uris',
  endpoint: 'register',
  feature: 'rp-initiated-logout',
  kind: 'validate',
  label: 'post_logout_redirect_uris を検証して登録する',
  spec: 'RP-Initiated Logout 1.0 §3.1 / RFC 7591 §2',
  function: 'registerPostLogoutRedirectUris',
  consumes: ['metadata', 'client', 'dpopClient', 'mtlsClient'],
  optional: ['dpopClient', 'mtlsClient'],
  produces: ['postLogoutClient', 'postLogoutRejection'],
  removable: false,
  after: ['validate-metadata', 'validate-dpop-client-metadata', 'validate-mtls-client-metadata'],
  before: ['store-client'],
});

/** What registerPostLogoutRedirectUris() decided. */
export interface PostLogoutRedirectUrisRegistration<Client> {
  /** The client to register, with post_logout_redirect_uris among its registered metadata. */
  postLogoutClient?: Client;
  /** The error response to answer with when post_logout_redirect_uris is not registrable. */
  postLogoutRejection?: EndpointResponse;
}

/**
 * 登録するクライアントのメタデータに `post_logout_redirect_uris` を入れて返す。
 *
 * `post_logout_redirect_uris` は、ログアウトの後にエンドユーザーを戻してよい URL の配列のクライアントメタデータである（RP-Initiated Logout 1.0 §3.1）。
 * リクエストのメタデータ（`metadata`。ソフトウェアステートメントを適用したもの）の値を確かめ、`client.metadata` に `post_logout_redirect_uris` の名前で入れたクライアントを `postLogoutClient` に入れて返す。
 * 登録エンドポイントは、このクライアントを保存し、201 のレスポンスで登録したメタデータとして返す（RFC 7591 §3.2.1）。
 * 保存したクライアントは `registrationMetadata` にこの値を持つので、ログアウトのエンドポイントの `postLogoutRedirectUrisOf()` が読む。
 * 省略したときは、何も入れずに空のオブジェクトを返す。
 *
 * 値は文字列の配列で、どの要素も、URL として読める絶対 URI で、`redirect_uris` と同じ規則（core の `validateRegisteredRedirectUris()`）に通らなければならない。
 * その規則は、フラグメントがないこと、`javascript:` などの危険なスキームでないこと、`http` ならホストがループバックアドレスであることを確かめる。
 * 前のステップ（メタデータの検証）が、動的クライアント登録の設定の `customClientMetadata` でこの値を登録していれば、リクエストの値の代わりにその値を確かめる。
 * `client` も `metadata` も書き換えない。
 *
 * 規則に反する値は登録せず、動的クライアント登録のエラーと同じ形（RFC 7591 §3.2.2）の 400 の `invalid_client_metadata`（キャッシュを禁止した JSON）のレスポンスの記述を `postLogoutRejection` に入れて返す。
 * 既定値に置き換えて登録を続けないのは、RP が登録の応答を読み比べない限り、ログアウトの後に戻れない理由に気付けないからである。
 * 動的クライアント登録の機能のエラーの型を使わないのは、この機能がその機能なしでも生成されるためである（そのときもこのファイルは生成されるが、登録エンドポイントがないので、どこからも呼ばれない）。
 *
 * @spec RP-Initiated Logout 1.0 §3.1
 * @spec RFC 7591 §2
 * @spec RFC 7591 §3.2.2
 */
export function registerPostLogoutRedirectUris<Client extends { readonly metadata: Readonly<Record<string, unknown>> }>(
  metadata: Readonly<Record<string, unknown>>,
  client: Client,
): PostLogoutRedirectUrisRegistration<Client> {
  const value = 'post_logout_redirect_uris' in client.metadata
    ? client.metadata['post_logout_redirect_uris']
    : metadata['post_logout_redirect_uris'];
  if (value === undefined) return {};
  if (!isRegistrablePostLogoutRedirectUris(value)) {
    return {
      postLogoutRejection: {
        status: 400,
        body: {
          error: 'invalid_client_metadata',
          error_description:
            'post_logout_redirect_uris must be an array of absolute URIs without a fragment that use neither a dangerous scheme nor non-loopback http',
        },
        headers: { 'Cache-Control': 'no-store', Pragma: 'no-cache' },
      },
    };
  }
  return { postLogoutClient: { ...client, metadata: { ...client.metadata, post_logout_redirect_uris: [...value] } } };
}

/**
 * 値が、登録できる `post_logout_redirect_uris` かを返す。
 *
 * 文字列の配列で、どの要素も `URL` として読め（スキームを持つ絶対 URI である）、core の `validateRegisteredRedirectUris()` が例外を投げないときに `true` を返す。
 * 空の配列は、登録できる値として `true` を返す。
 *
 * @spec RP-Initiated Logout 1.0 §3.1
 */
function isRegistrablePostLogoutRedirectUris(value: unknown): value is string[] {
  if (!Array.isArray(value) || !value.every((uri) => typeof uri === 'string' && isAbsoluteUri(uri))) {
    return false;
  }
  try {
    validateRegisteredRedirectUris(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * 文字列を `URL` として読めるかを返す。
 *
 * `URL` はスキームのない相対 URI を読めないので、読めれば絶対 URI である。
 */
function isAbsoluteUri(uri: string): boolean {
  try {
    new URL(uri);
    return true;
  } catch {
    return false;
  }
}
