import { originOf } from '../../../session-state.js';
import type { ProviderDependencies } from '../../../../../dependencies.js';
import { step } from '../../../../../endpoints/step.js';

export const meta = step({
  id: 'check-message-origin',
  endpoint: 'check-session',
  feature: 'session-management',
  kind: 'validate',
  label: 'メッセージの送り主がクライアントのオリジンかを確かめる',
  spec: 'OpenID Connect Session Management 1.0 §3.2',
  function: 'checkMessageOrigin',
  calls: ['clientResolver.findClient'],
  consumes: ['input'],
  produces: ['expected'],
  removable: false,
});

/** What the script of the check_session_iframe asks at GET /session/check/origin. */
export interface OriginCheckInput {
  /** The client_id of the message; null when the query has none. */
  clientId: string | null;
  /** The origin the message came from (MessageEvent.origin); null when the query has none. */
  origin: string | null;
}

/**
 * check_session_iframe に届いたメッセージの送り主のオリジンが、クライアントの redirect_uri のどれかのオリジンと一致すれば `true` を返す。
 *
 * `session_state` は、応答を受け取った redirect_uri のオリジンで計算するので、ほかのオリジンから届いたメッセージには iframe が計算せずに `error` を返す。
 * オリジンは、redirect_uri ごとに `originOf()` で求め、文字列として比べる。
 * `client_id` か `origin` が無いか空のとき、登録されていないクライアントのときは `false` を返す。
 *
 * @spec OpenID Connect Session Management 1.0 §3.2
 */
export async function checkMessageOrigin(
  deps: Pick<ProviderDependencies, 'clientResolver'>,
  input: OriginCheckInput,
): Promise<boolean> {
  const { clientId, origin } = input;
  if (!clientId || !origin) return false;
  const client = await deps.clientResolver.findClient(clientId);
  if (client === null) return false;
  return client.redirectUris.some((redirectUri) => originOf(redirectUri) === origin);
}
