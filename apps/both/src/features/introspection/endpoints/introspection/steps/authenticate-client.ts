import {
  extractClientCredentials,
  requireConfidentialIntrospectionCaller,
  resolveAuthenticatedTokenClient,
  validateClientAuthMethod,
  type MutualTlsClientAuthentication,
} from '@maronn-openid-connect/core';
import { verifyPresentedClientCredential, type VerifyPresentedClientCredentialDependencies } from '../../../../../client-auth.js';
import { step } from '../../../../../endpoints/step.js';
import type { ProviderDependencies } from '../../../../../dependencies.js';

export const meta = step({
  id: 'authenticate-client',
  endpoint: 'introspection',
  feature: 'introspection',
  kind: 'validate',
  label: 'コンフィデンシャルクライアントを認証する',
  spec: 'RFC 7662 §2.1 / OAuth 2.1 §2.3',
  function: 'authenticateIntrospectionClient',
  consumes: ['params', 'authorization', 'mutualTls'],
  optional: ['mutualTls'],
  produces: ['authenticatedClientId'],
  removable: false,
});

/**
 * クライアントを認証し、パブリッククライアントは拒む。
 *
 * 認証の手順はトークンエンドポイントと同じで、認証したクライアントの `client_id` を返す（OAuth 2.1 §2.3、OIDC Core 1.0 §9）。
 * `private_key_jwt` のクライアントアサーションの `aud` には、このエンドポイントの URL か issuer を求める。
 * 認証に失敗すると、中で呼ぶ core の関数が `TokenError`（`invalid_client` など）を投げる。
 * `mutualTls` は、機能のブロックがリクエストのクライアント証明書でクライアントを認証した結果である（mTLS の機能、RFC 8705 §2）。
 * core の `extractClientCredentials()` へ渡すと、ほかの認証情報を送っていないリクエストでは、その結果の方式（`self_signed_tls_client_auth` など）が使われた方式になる。
 * 結果が無ければ、証明書で認証する方式だけを登録したクライアントのリクエストは `invalid_client` で拒否される。
 * 呼び出し元がパブリッククライアントなら、`IntrospectionError`（`invalid_client`）を投げる。
 *
 * `token_endpoint_auth_method` を `none` で登録したクライアントは、公開されている `client_id` を示すだけで認証の手順を通るので、それを認証済みとして扱うと、誰でもトークンを探れてしまう。
 * 失効エンドポイントには、あえてこの確認を置いていない。
 * RFC 7009 §2.1 は、パブリッククライアントが自分のトークンを失効させることを認めているためである。
 *
 * @spec RFC 7662 §2.1
 * @spec RFC 9701 §5
 * @spec RFC 8705 §2
 */
export async function authenticateIntrospectionClient(
  deps: Pick<ProviderDependencies, 'tokenClientResolver'> & VerifyPresentedClientCredentialDependencies,
  params: Record<string, string>,
  authorization: string,
  mutualTls?: MutualTlsClientAuthentication,
): Promise<string> {
  const tokenClientResolver = deps.tokenClientResolver;
  const presentedCredentials = extractClientCredentials({
    params,
    authorizationHeader: authorization,
    mutualTls,
  });
  const introspectingClient = await resolveAuthenticatedTokenClient(
    presentedCredentials.clientId,
    tokenClientResolver,
  );
  validateClientAuthMethod(introspectingClient, presentedCredentials);
  await verifyPresentedClientCredential(deps, introspectingClient, presentedCredentials, '/introspect');
  requireConfidentialIntrospectionCaller(introspectingClient);
  return presentedCredentials.clientId;
}
