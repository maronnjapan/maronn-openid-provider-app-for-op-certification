import { Hono } from 'hono';
import { introspectionAcceptOf } from '../../../jwt-introspection-response/request.js';
import { signIntrospectionResponse } from '../../../jwt-introspection-response/steps/sign-response.js';
import { mtlsRequestOf } from '../../../mtls/request.js';
import { authenticateMtlsIntrospectionClient } from '../../../mtls/steps/authenticate-mtls-introspection-client.js';
import {
  dependenciesOf,
  sendResponse,
  type EndpointResponse,
  type ProviderDependencies,
} from '../../../../endpoints/handler.js';
import { introspectionRequestOf } from '../../request.js';
import { authenticateIntrospectionClient } from './steps/authenticate-client.js';
import { describeIntrospectedToken } from './steps/build-response.js';
import { parseIntrospectionRequest } from './steps/parse-request.js';
import { resolveIntrospectedToken } from './steps/resolve-token.js';
import { respondIntrospectionError } from './steps/respond-error.js';
import { respondIntrospection } from './steps/respond.js';

/**
 * Token Introspection endpoint (API layer).
 * RFC 7662 Section 2
 *
 * Each block below calls one step (one box of
 * `maronn-oidc graph --detail steps --endpoint introspection`): parse the
 * request, authenticate the confidential client, resolve the token, describe
 * it, and answer. A step that throws ends in respondIntrospectionError().
 *
 * Confidential client only — a caller registered with
 * token_endpoint_auth_method 'none' is rejected with invalid_client
 * (RFC 7662 §2.1 / RFC 9701 §5), because a public client_id alone is not
 * authentication. Response is always cache-busting per RFC 7662 Section 2.2.
 *
 * With the mtls extension, the (feature: mtls) block before client
 * authentication compares the client certificate of the request with the
 * certificates of a client registered with self_signed_tls_client_auth, or
 * with the subject of a client registered with tls_client_auth, and
 * [authenticate-client] takes its result as the authentication of the client
 * (RFC 8705 §2.1 / §2.2).
 */
export const introspectionApp = new Hono<{ Variables: Record<string, any> }>();

introspectionApp.post('/', async (c) => sendResponse(c, await introspect(dependenciesOf(c), c.req.raw)));

/**
 * イントロスペクションエンドポイントのステップを順に呼び、トークンの情報（JSON か、機能が署名した JWT）かエラーのレスポンスの記述を返す。
 */
async function introspect(deps: ProviderDependencies, request: Request): Promise<EndpointResponse> {
  try {
    // [parse-request] イントロスペクションリクエストを解析する — RFC 7662 §2.1
    const { params, authorization } = parseIntrospectionRequest(await introspectionRequestOf(request));

    // [authenticate-mtls-introspection-client] (feature: mtls) クライアント証明書でクライアントを認証する — RFC 8705 §2 / §2.1 / §2.2
    const mutualTls = await authenticateMtlsIntrospectionClient(deps, mtlsRequestOf(request), params);

    // [authenticate-client] コンフィデンシャルクライアントを認証する — RFC 7662 §2.1 / OAuth 2.1 §2.3
    const authenticatedClientId = await authenticateIntrospectionClient(deps, params, authorization, mutualTls);

    // [resolve-token] 提示されたトークンを取得する — RFC 7662 §2.1
    const resolved = await resolveIntrospectedToken(deps, params, authenticatedClientId);

    // [build-response] トークンの情報をまとめる（有効かどうか） — RFC 7662 §2.2
    const introspection = describeIntrospectedToken(resolved);

    // [sign-response] (feature: jwt-introspection-response) 求められたら署名付き JWT で応答する — RFC 9701 §4 / §5
    const signed = await signIntrospectionResponse(deps, introspectionAcceptOf(request), introspection, authenticatedClientId);
    if (signed) return signed;

    // [respond] 応答する（no-store） — RFC 7662 §2.2
    return respondIntrospection({ status: 200, body: introspection });
  } catch (error) {
    return respondIntrospectionError(error);
  }
}
