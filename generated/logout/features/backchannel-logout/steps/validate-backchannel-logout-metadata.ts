import { step } from '../../../endpoints/step.js';
import type { EndpointResponse } from '../../../endpoints/response.js';

export const meta = step({
  id: 'validate-backchannel-logout-metadata',
  endpoint: 'register',
  feature: 'backchannel-logout',
  kind: 'validate',
  label: 'バックチャネルのログアウトのメタデータを検証して登録する',
  spec: 'OIDC Back-Channel Logout 1.0 §2.2 / RFC 7591 §2',
  function: 'registerBackchannelLogoutMetadata',
  consumes: ['metadata', 'client', 'dpopClient', 'mtlsClient', 'postLogoutClient'],
  optional: ['dpopClient', 'mtlsClient', 'postLogoutClient'],
  produces: ['backchannelLogoutClient', 'backchannelLogoutRejection'],
  removable: false,
  after: ['validate-metadata', 'validate-dpop-client-metadata', 'validate-mtls-client-metadata', 'validate-post-logout-redirect-uris'],
  before: ['store-client'],
});

/** What registerBackchannelLogoutMetadata() decided. */
export interface BackchannelLogoutMetadataRegistration<Client> {
  /** The client to register, with the back-channel logout metadata among its registered metadata. */
  backchannelLogoutClient?: Client;
  /** The error response to answer with when the back-channel logout metadata is not registrable. */
  backchannelLogoutRejection?: EndpointResponse;
}

/**
 * 登録するクライアントのメタデータに、バックチャネルのログアウトのメタデータを入れて返す。
 *
 * `backchannel_logout_uri` は、OP がログアウトトークンを POST する RP の URL で、`backchannel_logout_session_required` は、RP がログアウトトークンに `sid` を求めるかを示す真偽値である（Back-Channel Logout 1.0 §2.2）。
 * リクエストのメタデータ（`metadata`。ソフトウェアステートメントを適用したもの）の値を確かめ、`client.metadata` に同じ名前で入れたクライアントを `backchannelLogoutClient` に入れて返す。
 * `backchannel_logout_uri` は、送られたときだけ入れる。
 * `backchannel_logout_session_required` は、省略されていれば仕様の既定値の `false` を入れる。
 * 登録エンドポイントは、このクライアントを保存し、201 のレスポンスで登録したメタデータとして返す（RFC 7591 §3.2.1）。
 * 保存したクライアントは `registrationMetadata` にこれらの値を持つので、ログアウトトークンを送る `notifyBackchannelLogout()` が `backchannelLogoutUriOf()` で読む。
 *
 * `backchannel_logout_uri` は、文字列で、`isRegistrableBackchannelLogoutUri()` に通らなければならない。
 * つまり、絶対 URI で、フラグメントを含まず、スキームが `https` か、機密クライアント（`clientType` が `confidential`）の登録なら `http` である。
 * OP がログアウトトークンを送る先の規則（`isAllowedBackchannelLogoutUri()`。`https` の公開されたホストだけ）は、ここでは当てず、送る前に当てる。
 * そのため、機密クライアントの `http` の URI や、プライベートアドレスの URI も登録する。設定の `allowInsecureClientJwksUri` が `false` なら、OP はそこへ送らない。
 * `backchannel_logout_session_required` は真偽値でなければならない。
 * 前のステップ（メタデータの検証）が、動的クライアント登録の設定の `customClientMetadata` でこれらの値を登録していれば、リクエストの値の代わりにその値を確かめる。
 * `client` も `metadata` も書き換えない。
 *
 * 規則に反する値は登録せず、動的クライアント登録のエラーと同じ形（RFC 7591 §3.2.2）の 400 の `invalid_client_metadata`（キャッシュを禁止した JSON）のレスポンスの記述を `backchannelLogoutRejection` に入れて返す。
 * 既定値に置き換えて登録を続けないのは、RP が登録の応答を読み比べない限り、ログアウトが届かない理由に気付けないからである。
 * 動的クライアント登録の機能のエラーの型を使わないのは、この機能がその機能なしでも生成されるためである（そのときもこのファイルは生成されるが、登録エンドポイントがないので、どこからも呼ばれない）。
 *
 * @spec OIDC Back-Channel Logout 1.0 §2.2
 * @spec RFC 7591 §2
 * @spec RFC 7591 §3.2.2
 */
export function registerBackchannelLogoutMetadata<
  Client extends { readonly clientType: 'confidential' | 'public'; readonly metadata: Readonly<Record<string, unknown>> },
>(
  metadata: Readonly<Record<string, unknown>>,
  client: Client,
): BackchannelLogoutMetadataRegistration<Client> {
  const uri = registeredValueOf(metadata, client, 'backchannel_logout_uri');
  const sessionRequired = registeredValueOf(metadata, client, 'backchannel_logout_session_required');
  if (uri !== undefined && (typeof uri !== 'string' || !isRegistrableBackchannelLogoutUri(uri, client.clientType === 'confidential'))) {
    return {
      backchannelLogoutRejection: invalidClientMetadata(
        'backchannel_logout_uri must be an absolute URI without a fragment that uses https, or http for a confidential client',
      ),
    };
  }
  if (sessionRequired !== undefined && typeof sessionRequired !== 'boolean') {
    return { backchannelLogoutRejection: invalidClientMetadata('backchannel_logout_session_required must be a boolean') };
  }
  return {
    backchannelLogoutClient: {
      ...client,
      metadata: {
        ...client.metadata,
        ...(uri === undefined ? {} : { backchannel_logout_uri: uri }),
        backchannel_logout_session_required: sessionRequired ?? false,
      },
    },
  };
}

/**
 * URI が、`backchannel_logout_uri` として登録できるかを返す。
 *
 * 次の条件をすべて満たすときだけ `true` を返す（Back-Channel Logout 1.0 §2.2）。
 * - `URL` として読める（スキームを持つ絶対 URI である）。
 * - フラグメントを含まない。空のフラグメント（末尾の `#`）も断る。
 * - スキームが `https` である。`http` は `allowHttp` が `true`（機密クライアントの登録）のときだけ認める。
 *
 * 条文は、`http` を、クライアントの種別が機密で、OP が `http` の RP の URI を認めるときだけ使ってよいとしている。
 * この関数は、機密クライアントの `http` を登録で認め、送るかどうかは送る前の `isAllowedBackchannelLogoutUri()` に任せる。
 *
 * @spec OIDC Back-Channel Logout 1.0 §2.2
 */
function isRegistrableBackchannelLogoutUri(uri: string, allowHttp: boolean): boolean {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (uri.includes('#')) return false;
  return url.protocol === 'https:' || (allowHttp && url.protocol === 'http:');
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
