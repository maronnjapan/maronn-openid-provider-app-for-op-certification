import { assertParExpiresInSeconds } from './par-request.js';
import { shared } from '../../shared.js';

/**
 * PAR settings, read by the par endpoint and the resolve-pushed-request step
 * of the authorization endpoint.
 *
 * - expiresInSeconds: request_uri lifetime. RFC 9126 §2.2 recommends 5–600
 *   seconds; values outside that range fail fast at module load.
 * - requirePushedAuthorizationRequests: RFC 9126 §5. When true, /authorize
 *   rejects any request that did not go through this endpoint, and discovery
 *   advertises require_pushed_authorization_requests: true.
 */
export const parConfig = shared('parConfig', () => ({
  expiresInSeconds: 60,
  requirePushedAuthorizationRequests: true,
  // 設定したときだけ、署名した要求オブジェクトを必須とする。
  signedRequestAlgorithms: ['ES256', 'PS256'] as readonly string[] | undefined,
  requireHttpsRedirectUri: true,
  // 有効な要求を開き直せる期間を認可の完了までに限り、完了時に一度だけ消費する。
  allowPendingRequestReuse: true,
  redirectErrorsToRegisteredUri: true,
  responseModes: ['jwt', 'query.jwt'] as readonly string[] | undefined,
}));

assertParExpiresInSeconds(parConfig.expiresInSeconds);
