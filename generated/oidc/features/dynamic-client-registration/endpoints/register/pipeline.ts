import { Hono } from 'hono';
import {
  dependenciesOf,
  sendResponse,
  type EndpointResponse,
  type ProviderDependencies,
} from '../../../../endpoints/handler.js';
import { registrationRequestBodyOf, registrationRequestHeadersOf } from '../../request.js';
import { checkRegistrationRequestHeaders } from './steps/check-request-headers.js';
import { parseRegistrationRequest } from './steps/parse-request.js';
import { respondRegistrationError } from './steps/respond-error.js';
import { respondRegistration } from './steps/respond.js';
import { storeRegisteredClient } from './steps/store-client.js';
import { validateRegistrationMetadata } from './steps/validate-metadata.js';
import { verifyRegistrationAccess } from './steps/verify-initial-access-token.js';
import { resolveRegistrationMetadata } from './steps/verify-software-statement.js';

/**
 * Dynamic Client Registration (RFC 7591).
 *
 * This endpoint was generated because the OP was created with
 * `--enable dynamic-client-registration`.
 *
 * The client POSTs its metadata here as JSON — optionally bundled in a signed
 * software statement of a publisher this OP trusts — and receives a freshly
 * minted client_id (and, for confidential clients, a client_secret) that works
 * on /authorize and /token right away. Registration is open by default
 * (RFC 7591 §3.1 SHOULD) and a software_statement is ignored (§3.1.1); set
 * verifyInitialAccessToken / verifySoftwareStatement of ../../config.ts to
 * require them and verify them with functions of your own — this code
 * verifies neither. Metadata beyond the standard fields is accepted through
 * customClientMetadata of the same config.
 * Each block below calls one step (one box of
 * `maronn-oidc graph --detail steps --endpoint register`).
 *
 * With the dpop extension, the (feature: dpop) block after the metadata is
 * validated registers dpop_bound_access_tokens (RFC 9449 §5.2): a boolean,
 * false when omitted, stored with the client and returned in the 201
 * response; any other value is refused with 400 invalid_client_metadata.
 * With the mtls extension, the (feature: mtls) block after it registers
 * tls_client_certificate_bound_access_tokens the same way (RFC 8705 §3.4),
 * and refuses a registration that sets it and dpop_bound_access_tokens both
 * true: one token carries one binding. For a client of tls_client_auth it
 * also registers the one subject alternative name expected in the
 * certificate (tls_client_auth_san_dns, tls_client_auth_san_uri,
 * tls_client_auth_san_ip or tls_client_auth_san_email; RFC 8705 §2.1.2), and
 * refuses a registration with none, with more than one, or with
 * tls_client_auth_subject_dn.
 * With the rp-initiated-logout feature, the (feature: rp-initiated-logout)
 * block after them registers post_logout_redirect_uris (RP-Initiated Logout
 * 1.0 §3.1): an array of absolute URIs under the rules of redirect_uris,
 * stored with the client and returned in the 201 response; any other value is
 * refused with 400 invalid_client_metadata.
 * With the backchannel-logout feature, the (feature: backchannel-logout)
 * block after it registers backchannel_logout_uri, the URL the OP POSTs
 * Logout Tokens to (Back-Channel Logout 1.0 §2.2): an absolute https URI
 * without a fragment, or an http one for a confidential client. The OP
 * checks the host it sends to (https of a public host, the rule of a
 * jwks_uri) only when it sends. It also registers
 * backchannel_logout_session_required, a boolean, false when omitted; both
 * are stored with the client and returned in the 201 response, and any other
 * value is refused with 400 invalid_client_metadata.
 * With the frontchannel-logout feature, the (feature: frontchannel-logout)
 * block after it registers frontchannel_logout_uri, the URL the logout page
 * opens in an iframe (Front-Channel Logout 1.0 §2): an absolute URI without a
 * fragment on the scheme, host and port of one of the redirect_uris, https,
 * or http for a confidential client. It also registers
 * frontchannel_logout_session_required, a boolean, false when omitted; both
 * are stored with the client and returned in the 201 response, and any other
 * value is refused with 400 invalid_client_metadata.
 * Without these blocks the client is stored and returned as validated.
 *
 * NOTE (RFC 7591 §5): per-IP rate limiting is deliberately left to the
 * deployment layer (reverse proxy / platform); this endpoint only enforces the
 * inventory and body-size caps of config.ts. Open registration grants no trust:
 * what an issued client can do stays bounded by the same validation as a static
 * client (PKCE, exact redirect_uri match, client authentication).
 */
export const registerApp = new Hono<{ Variables: Record<string, any> }>();

registerApp.post('/', async (c) => sendResponse(c, await register(dependenciesOf(c), c.req.raw)));

/**
 * クライアント登録エンドポイントのステップを順に呼び、登録したクライアントを返す 201 のレスポンスかエラーレスポンスの記述を返す。
 *
 * ボディは、ヘッダーを確かめるステップの後で読む。
 * そのステップが拒否したリクエストのボディは読まない。
 */
async function register(deps: ProviderDependencies, request: Request): Promise<EndpointResponse> {
  try {
    // [verify-initial-access-token] 登録してよいリクエストか確かめる — OIDC Dynamic Client Registration 1.0 §3 / RFC 6750 §3.1
    await verifyRegistrationAccess(deps, registrationRequestHeadersOf(request));

    // [check-request-headers] メディアタイプと本文の大きさを確かめる — RFC 7591 §3.1
    checkRegistrationRequestHeaders(deps, registrationRequestHeadersOf(request));

    // [parse-request] JSON のメタデータを読み取る — RFC 7591 §3.1
    const registration = parseRegistrationRequest(deps, await registrationRequestBodyOf(request));

    // [verify-software-statement] ソフトウェアステートメントを検証して適用する — RFC 7591 §2.3 / §3.1.1
    const metadata = await resolveRegistrationMetadata(deps, registration);

    // [validate-metadata] メタデータを検証してクライアントを組み立てる — RFC 7591 §2 / §2.1
    const client = validateRegistrationMetadata(deps, metadata);

    const dpopClient = undefined;

    const mtlsClient = undefined;

    const postLogoutClient = undefined;

    const backchannelLogoutClient = undefined;

    const frontchannelLogoutClient = undefined;

    // [store-client] 登録数の上限を確かめてクライアントを保存する — RFC 7591 §5
    await storeRegisteredClient(deps, frontchannelLogoutClient ?? backchannelLogoutClient ?? postLogoutClient ?? mtlsClient ?? dpopClient ?? client);

    // [respond] 201 と登録レスポンスで応答する — RFC 7591 §3.2.1
    return respondRegistration(frontchannelLogoutClient ?? backchannelLogoutClient ?? postLogoutClient ?? mtlsClient ?? dpopClient ?? client);
  } catch (error) {
    return respondRegistrationError(error);
  }
}
