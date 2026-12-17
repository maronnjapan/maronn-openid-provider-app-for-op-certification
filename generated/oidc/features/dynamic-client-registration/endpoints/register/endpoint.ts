import { defineEndpoint } from '../../../../endpoints/step.js';

/**
 * クライアントが JSON で送ったメタデータを検証してクライアントを登録し、201 で `client_id` と登録したすべてのメタデータを返す。
 * `client_secret` で認証する方式を登録したクライアントには、発行した `client_secret` も返す。
 * 設定で求めたときは、メタデータを検証する前に、初期アクセストークンとソフトウェアステートメントを設定の関数で検証する。
 * DPoP の機能があれば、`dpop_bound_access_tokens`（真偽値。省略すると `false`）も検証して登録し、レスポンスで返す。
 * RP-Initiated Logout の機能があれば、`post_logout_redirect_uris`（絶対 URI の配列）も検証して登録し、レスポンスで返す。
 * Back-Channel Logout の機能があれば、`backchannel_logout_uri`（フラグメントのない `https` の絶対 URI。機密クライアントは `http` も可）と `backchannel_logout_session_required`（真偽値。省略すると `false`）も検証して登録し、レスポンスで返す。
 * Front-Channel Logout の機能があれば、`frontchannel_logout_uri`（フラグメントのない絶対 URI で、スキーム・ホスト・ポートが `redirect_uris` のどれかと同じもの。`https` で、機密クライアントは `http` も可）と `frontchannel_logout_session_required`（真偽値。省略すると `false`）も検証して登録し、レスポンスで返す。
 *
 * 初期アクセストークンがないか拒否されたときは 401、ボディやメタデータの誤りとソフトウェアステートメントの拒否には 400、登録数が上限に達したときは 429 で応答する。
 *
 * `--enable dynamic-client-registration` を指定したときに生成される。
 *
 * @spec RFC 7591 §3
 */
export const endpoint = defineEndpoint({
  id: 'register',
  order: 120,
  label: 'クライアント登録エンドポイント',
  path: '/register',
  methods: ['POST'],
  layer: 'api',
  group: { id: 'client-registration', label: '動的クライアント登録（RFC 7591）' },
  spec: 'RFC 7591 §3',
  feature: 'dynamic-client-registration',
  rearrangeable: true,
  // Defined before the first step: the request the block function takes (the mappers of request.ts read it).
  initial: ['request'],
  steps: [
    'verify-initial-access-token',
    'check-request-headers',
    'parse-request',
    'verify-software-statement',
    'validate-metadata',
    'store-client',
    'respond',
    'respond-error',
  ],
  errorStep: 'respond-error',
  edges: {
    chain: true,
  },
  journeys: [
    { from: 'register', to: 'authorize', label: 'client_id', kind: 'flow', order: 20 },
  ],
});
