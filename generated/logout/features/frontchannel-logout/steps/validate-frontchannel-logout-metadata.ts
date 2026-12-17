import { isRegistrableFrontChannelLogoutUri } from '../logout-uri.js';
import { step } from '../../../endpoints/step.js';
import type { EndpointResponse } from '../../../endpoints/response.js';

export const meta = step({
  id: 'validate-frontchannel-logout-metadata',
  endpoint: 'register',
  feature: 'frontchannel-logout',
  kind: 'validate',
  label: 'フロントチャネルのログアウトのメタデータを検証して登録する',
  spec: 'OIDC Front-Channel Logout 1.0 §2 / RFC 7591 §2',
  function: 'registerFrontchannelLogoutMetadata',
  consumes: ['metadata', 'client', 'dpopClient', 'mtlsClient', 'postLogoutClient', 'backchannelLogoutClient'],
  optional: ['dpopClient', 'mtlsClient', 'postLogoutClient', 'backchannelLogoutClient'],
  produces: ['frontchannelLogoutClient', 'frontchannelLogoutRejection'],
  removable: false,
  after: [
    'validate-metadata',
    'validate-dpop-client-metadata',
    'validate-mtls-client-metadata',
    'validate-post-logout-redirect-uris',
    'validate-backchannel-logout-metadata',
  ],
  before: ['store-client'],
});

/** What registerFrontchannelLogoutMetadata() decided. */
export interface FrontchannelLogoutMetadataRegistration<Client> {
  /** The client to register, with the front-channel logout metadata among its registered metadata. */
  frontchannelLogoutClient?: Client;
  /** The error response to answer with when the front-channel logout metadata is not registrable. */
  frontchannelLogoutRejection?: EndpointResponse;
}

/**
 * 登録するクライアントのメタデータに、フロントチャネルのログアウトのメタデータを入れて返す。
 *
 * `frontchannel_logout_uri` は、OP がログアウトの画面の iframe で開く RP の URL で、`frontchannel_logout_session_required` は、RP がその URL に `iss` と `sid` を求めるかを示す真偽値である（Front-Channel Logout 1.0 §2）。
 * リクエストのメタデータ（`metadata`。ソフトウェアステートメントを適用したもの）の値を確かめ、`client.metadata` に同じ名前で入れたクライアントを `frontchannelLogoutClient` に入れて返す。
 * `frontchannel_logout_uri` は、送られたときだけ入れる。
 * `frontchannel_logout_session_required` は、省略されていれば仕様の既定値の `false` を入れる。
 * 登録エンドポイントは、このクライアントを保存し、201 のレスポンスで登録したメタデータとして返す（RFC 7591 §3.2.1）。
 * 保存したクライアントは `registrationMetadata` にこれらの値を持つので、iframe で開く URI を返す `frontchannelLogoutUrisOf()` が `frontchannelLogoutUriOf()` で読む。
 *
 * `frontchannel_logout_uri` は、文字列で、`isRegistrableFrontChannelLogoutUri()` に通らなければならない。
 * つまり、絶対 URI で、フラグメントを含まず、スキーム・ホスト・ポートが、登録する `redirect_uris`（`client.redirectUris`）のどれかと同じでなければならない。
 * スキームは `https` で、`http` は機密クライアント（`clientType` が `confidential`）の登録にだけ認める。
 * 動的クライアント登録は、ループバックのホストのほかには `http` の `redirect_uris` を受け付けないので、`http` の `frontchannel_logout_uri` を登録できるのは、ループバックのホストの `http` の `redirect_uris` を登録した機密クライアントだけである。
 * `frontchannel_logout_session_required` は真偽値でなければならない。
 * 前のステップ（メタデータの検証）が、動的クライアント登録の設定の `customClientMetadata` でこれらの値を登録していれば、リクエストの値の代わりにその値を確かめる。
 * `client` も `metadata` も書き換えない。
 *
 * 規則に反する値は登録せず、動的クライアント登録のエラーと同じ形（RFC 7591 §3.2.2）の 400 の `invalid_client_metadata`（キャッシュを禁止した JSON）のレスポンスの記述を `frontchannelLogoutRejection` に入れて返す。
 * 既定値に置き換えて登録を続けないのは、RP が登録の応答を読み比べない限り、ログアウトが届かない理由に気付けないからである。
 * 動的クライアント登録の機能のエラーの型を使わないのは、この機能がその機能なしでも生成されるためである（そのときもこのファイルは生成されるが、登録エンドポイントがないので、どこからも呼ばれない）。
 *
 * @spec OIDC Front-Channel Logout 1.0 §2
 * @spec RFC 7591 §2
 * @spec RFC 7591 §3.2.2
 */
export function registerFrontchannelLogoutMetadata<
  Client extends {
    readonly clientType: 'confidential' | 'public';
    readonly redirectUris: readonly string[];
    readonly metadata: Readonly<Record<string, unknown>>;
  },
>(
  metadata: Readonly<Record<string, unknown>>,
  client: Client,
): FrontchannelLogoutMetadataRegistration<Client> {
  const uri = registeredValueOf(metadata, client, 'frontchannel_logout_uri');
  const sessionRequired = registeredValueOf(metadata, client, 'frontchannel_logout_session_required');
  if (
    uri !== undefined
    && (typeof uri !== 'string'
      || !isRegistrableFrontChannelLogoutUri(uri, {
        redirectUris: client.redirectUris,
        allowHttp: client.clientType === 'confidential',
      }))
  ) {
    return {
      frontchannelLogoutRejection: invalidClientMetadata(
        'frontchannel_logout_uri must be an absolute URI without a fragment on the scheme, host and port of a redirect_uri, using https, or http for a confidential client',
      ),
    };
  }
  if (sessionRequired !== undefined && typeof sessionRequired !== 'boolean') {
    return { frontchannelLogoutRejection: invalidClientMetadata('frontchannel_logout_session_required must be a boolean') };
  }
  return {
    frontchannelLogoutClient: {
      ...client,
      metadata: {
        ...client.metadata,
        ...(uri === undefined ? {} : { frontchannel_logout_uri: uri }),
        frontchannel_logout_session_required: sessionRequired ?? false,
      },
    },
  };
}

/**
 * 登録するメタデータの値を返す。
 *
 * 前のステップが `client.metadata` にその名前を入れていれば（動的クライアント登録の設定の `customClientMetadata`）その値を、入れていなければリクエストのメタデータの値を返す。
 */
function registeredValueOf(
  metadata: Readonly<Record<string, unknown>>,
  client: { readonly metadata: Readonly<Record<string, unknown>> },
  name: string,
): unknown {
  return name in client.metadata ? client.metadata[name] : metadata[name];
}

/**
 * 400 の `invalid_client_metadata` のレスポンスの記述を返す。
 *
 * 本文は動的クライアント登録のエラーと同じ形の JSON で、キャッシュを禁止するヘッダーを付ける。
 *
 * @spec RFC 7591 §3.2.2
 */
function invalidClientMetadata(description: string): EndpointResponse {
  return {
    status: 400,
    body: { error: 'invalid_client_metadata', error_description: description },
    headers: { 'Cache-Control': 'no-store', Pragma: 'no-cache' },
  };
}
