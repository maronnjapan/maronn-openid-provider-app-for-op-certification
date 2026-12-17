import {
  type IntrospectionResponse,
  selectSigningKeyByAlg,
} from '@maronn-openid-connect/core';
import { TOKEN_INTROSPECTION_JWT_MEDIA_TYPE, acceptsIntrospectionJwt } from '../accept.js';
import { createIntrospectionResponseJwt } from '../response-jwt.js';
import { restrictIntrospectionResponseToCaller } from '../audience.js';
import { respondIntrospection } from '../../introspection/endpoints/introspection/steps/respond.js';
import { step } from '../../../endpoints/step.js';
import type { ProviderDependencies } from '../../../dependencies.js';
import type { EndpointResponse } from '../../../endpoints/response.js';

export const meta = step({
  id: 'sign-response',
  endpoint: 'introspection',
  feature: 'jwt-introspection-response',
  kind: 'dispatch',
  label: '求められたら署名付き JWT で応答する',
  spec: 'RFC 9701 §4 / §5',
  function: 'signIntrospectionResponse',
  consumes: ['request', 'introspection', 'authenticatedClientId'],
  produces: [],
  removable: false,
  after: ['build-response'],
});

/**
 * JWT 形式が求められたら、署名付きの JWT で応答する。
 *
 * `Accept` ヘッダーが `application/token-introspection+jwt` を示す呼び出し元には、イントロスペクションのレスポンスを署名付きの JWT にし、`Content-Type` をそのメディアタイプにして返す。
 * JWT にする前に、レスポンスを呼び出し元に見せてよい内容に絞り、レスポンスには `Cache-Control: no-store` を付ける。
 * それ以外のリクエスト（`Accept` がない、`application/json`、ワイルドカード）では `undefined` を返し、次の `respond` ステップが JSON で応答する。
 * 設定した署名方式の鍵が登録されていなければ例外を投げ、`server_error` の応答になる。
 *
 * このステップはクライアントの認証とトークンの検索の後に置くので、`Accept` ヘッダーでそのどちらかを飛ばすことはできない（RFC 9701 §8.2 のダウングレードの防止）。
 *
 * @spec RFC 9701 §4
 * @spec RFC 9701 §5
 */
export async function signIntrospectionResponse(
  deps: Pick<ProviderDependencies, 'signingKeys' | 'config'>,
  accept: string | null,
  introspection: IntrospectionResponse,
  authenticatedClientId: string,
): Promise<EndpointResponse | undefined> {
  if (!acceptsIntrospectionJwt(accept ?? undefined)) return undefined;

  // 署名付きの JWT にする前に、レスポンスのメンバーを、認証した呼び出し元に見せてよいものに絞る（RFC 9701 §3、§5）。
  // 呼び出し元が、トークンの発行先のクライアントでも `aud` に含まれるものでもなければ、登録されていないトークンと区別できない `{ active: false }` にする。
  const restrictedResponse = restrictIntrospectionResponseToCaller(
    introspection,
    authenticatedClientId,
  );
  const signingAlg = deps.config.introspectionSigningAlg;
  const introspectionSigningKey = selectSigningKeyByAlg(deps.signingKeys, signingAlg);
  const responseJwt = await createIntrospectionResponseJwt({
    issuer: deps.config.issuer,
    audience: authenticatedClientId,
    introspection: restrictedResponse,
    signingKey: introspectionSigningKey,
    signingAlg,
  });
  // 成功のレスポンスは JWS のコンパクト形式の文字列そのもので、専用のメディアタイプ（`application/token-introspection+jwt`）で返す（RFC 9701 §5）。
  return respondIntrospection({
    status: 200,
    text: responseJwt,
    headers: { 'Content-Type': TOKEN_INTROSPECTION_JWT_MEDIA_TYPE },
  });
}
