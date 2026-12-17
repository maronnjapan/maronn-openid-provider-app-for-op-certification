/**
 * Sending the Logout Tokens of Back-Channel Logout 1.0 §2.5: when the logout
 * endpoint ends a browser session (the session.ended hook of feature.ts), the
 * OP POSTs one Logout Token to the backchannel_logout_uri of every client the
 * session logged into, in parallel.
 *
 * The outbound request follows core fetchRequestObjectByReference(): the
 * target is checked first (the rule of a client jwks_uri), the fetch is the
 * injected outboundFetch, redirects are not followed, the request is aborted
 * after a timeout, and the body of the answer is discarded. A failure is
 * logged with the host and the reason only, never thrown and never retried:
 * the session is already gone, and the End-User's logout goes on.
 */
import { buildLogoutRequestBody, isSuccessfulLogoutResponse } from './logout-request.js';
import type { RegisteredClient } from '../../config.js';
import type { ProviderDependencies } from '../../dependencies.js';
import type { SessionEndedDependencies, SessionEndedInput } from '../feature.js';
import { backchannelLogoutUriOf, isAllowedBackchannelLogoutUri } from './client-metadata.js';
import { backchannelLogoutConfig } from './config.js';
import { selectLogoutTokenSigningKey, signLogoutToken } from './logout-token.js';

/**
 * ログアウトトークンを、クライアントの `backchannel_logout_uri` へ一度だけ POST し、RP がログアウトしたと答えたかを返す。
 *
 * 送る前に、宛先を `isAllowedBackchannelLogoutUri()` で、クライアントの `jwks_uri` と同じ規則に照らす。
 * `https` でない URI と、`localhost` やループバック・私設・リンクローカルの IP リテラルを指す URI には送らない（設定の `allowInsecureClientJwksUri` が `true` なら送る）。
 * 本文は `application/x-www-form-urlencoded` の `logout_token` だけで（`buildLogoutRequestBody()`）、依存の `outboundFetch`（なければ `globalThis.fetch`）で送る。
 * リダイレクトには従わず（`redirect: 'manual'`）、`backchannelLogoutConfig.requestTimeoutMs`（既定 5000 ミリ秒）で打ち切る。
 * リダイレクト先は、宛先の規則に照らしていないからである。
 * 応答の本文は読まずに捨て、200 と 204 を成功とする（`isSuccessfulLogoutResponse()`）。
 *
 * 送らなかったときと失敗したとき（ほかの状態コード、リダイレクト、打ち切り、接続の失敗）は、宛先のホストと理由だけを `console.warn` に書いて `false` を返す。
 * トークンと URI の全体はログに書かない。
 * 投げず、送り直さない。
 *
 * @spec OIDC Back-Channel Logout 1.0 §2.5
 * @spec OIDC Back-Channel Logout 1.0 §2.8
 * @spec RFC 8725 §3.10
 */
export async function sendLogoutRequest(
  deps: Pick<ProviderDependencies, 'config' | 'outboundFetch'>,
  input: { uri: string; logoutToken: string },
): Promise<boolean> {
  const { uri, logoutToken } = input;
  if (!isAllowedBackchannelLogoutUri(uri, deps.config.allowInsecureClientJwksUri)) {
    console.warn(
      `[oidc-provider] did not send a back-channel logout request to ${hostOf(uri)}: the backchannel_logout_uri is not an https URL of a public host without userinfo or a fragment`,
    );
    return false;
  }
  const fetchLogout = deps.outboundFetch ?? globalThis.fetch;
  let response: Response;
  try {
    // `redirect: 'error'` は、すべての実行環境の fetch が受け付けるわけではない（Cloudflare Workers）。
    // そのため `manual` にし、リダイレクトは 3xx（か opaqueredirect）の応答として失敗にする。
    response = await fetchLogout(uri, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: buildLogoutRequestBody(logoutToken),
      redirect: 'manual',
      signal: AbortSignal.timeout(backchannelLogoutConfig.requestTimeoutMs),
    });
  } catch (error) {
    console.warn(`[oidc-provider] the back-channel logout request to ${hostOf(uri)} failed (${errorNameOf(error)})`);
    return false;
  }
  try {
    await response.body?.cancel();
  } catch {
    // 本文は使わないので、取り消しに失敗しても困らない。
  }
  if (isSuccessfulLogoutResponse(response.status)) return true;
  console.warn(
    `[oidc-provider] the back-channel logout request to ${hostOf(uri)} was answered with ${
      String(response.type) === 'opaqueredirect' ? 'a redirect' : `HTTP ${response.status}`
    }`,
  );
  return false;
}

/**
 * 終えたセッションにログインしたクライアントのうち、`backchannel_logout_uri` を登録したクライアントへ、ログアウトトークンを並べて送る。
 *
 * クライアントは依存の `clientResolver` で探し、`backchannelLogoutUriOf()` で `backchannel_logout_uri` を読む。
 * 見つからないクライアントと、`backchannel_logout_uri` を登録していないクライアントには送らない。
 * クライアントごとに、そのクライアントの ID トークンと同じ鍵（`selectLogoutTokenSigningKey()`）で `signLogoutToken()` が署名し、`sendLogoutRequest()` で送る。
 * `sub` には、セッションのエンドユーザーをそのまま入れる。
 * この OP の `sub` は `public` の Subject Identifier だけで（ディスカバリーの `subject_types_supported`）、ID トークンもセッションのエンドユーザーをそのまま `sub` に入れるからである。
 * `sid` には、ID トークンと同じ値（`input.sid`）を入れる。
 * 発行する時刻は、すべてのトークンで同じにする。
 *
 * 送信はすべて同時に始め、すべてが終わるか打ち切られるまで待つ。
 * 1 件ずつ順に送ると、遅い RP の数だけエンドユーザーの待つ時間が延びるからである。
 * クライアントを探せないとき、署名できないとき（その `alg` の鍵がない）も、宛先のホスト（分かれば）と理由だけを `console.warn` に書いて、ほかのクライアントへの送信を続ける。
 * どの失敗でも投げない。
 *
 * @spec OIDC Back-Channel Logout 1.0 §2.3
 * @spec OIDC Back-Channel Logout 1.0 §2.4
 * @spec OIDC Back-Channel Logout 1.0 §2.5
 */
export async function notifyBackchannelLogout(deps: SessionEndedDependencies, input: SessionEndedInput): Promise<void> {
  const issuedAt = Math.floor(Date.now() / 1000);
  await Promise.all(
    input.clientIds.map(async (clientId) => {
      let uri: string | undefined;
      try {
        const client = (await deps.clientResolver.findClient(clientId)) as RegisteredClient | null;
        uri = client === null ? undefined : backchannelLogoutUriOf(client);
        if (client === null || uri === undefined) return;
        const logoutToken = await signLogoutToken(deps, {
          signingKey: selectLogoutTokenSigningKey(deps, client),
          clientId,
          subject: input.subject,
          sid: input.sid,
          issuedAt,
        });
        await sendLogoutRequest(deps, { uri, logoutToken });
      } catch (error) {
        console.warn(
          `[oidc-provider] could not send a back-channel logout request${uri === undefined ? '' : ` to ${hostOf(uri)}`} (${errorNameOf(error)})`,
        );
      }
    }),
  );
}

/**
 * URI のホスト（ポートを含む）を返し、URL として読めなければ `an invalid URL` を返す。
 *
 * ログに、パスやクエリや userinfo を含む URI の全体を書かないために使う。
 */
function hostOf(uri: string): string {
  try {
    return new URL(uri).host;
  } catch {
    return 'an invalid URL';
  }
}

/**
 * 投げられた値の名前（`TimeoutError`、`TypeError` など）を返し、名前がなければ `Error` を返す。
 *
 * ログに失敗の種類だけを書き、元のメッセージは書かないために使う。
 */
function errorNameOf(error: unknown): string {
  return error instanceof Error || (typeof error === 'object' && error !== null && 'name' in error)
    ? String((error as { name: unknown }).name)
    : 'Error';
}
