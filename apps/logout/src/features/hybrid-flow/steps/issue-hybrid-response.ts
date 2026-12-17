import {
  AuthorizationError,
  completeAuthTransaction,
  isHybridResponseType,
  type AuthTransaction,
} from '@maronn-openid-connect/core';
import { buildClearedTransactionCookie } from '../../../cookies.js';
import {
  restoreResponseMode,
  type AuthorizationResponseParameters,
  type ResponseModeTransaction,
} from '../../../endpoints/authorize/response-mode.js';
import type { ConsentOutcome } from '../../../endpoints/consent/screen.js';
import { recordConsentDecision } from '../../../endpoints/consent/steps/record-consent.js';
import { step } from '../../../endpoints/step.js';
import { idTokenSidOf } from '../../../logged-in-clients.js';
import { sessionResponseExtrasOf } from '../../../session-response.js';
import { resolveGrantableScopes } from '../../../scopes.js';
import type { AuthSessionInfo } from '../../../store.js';
import { createFragmentResponseMode } from '../../implicit-flow/response-mode.js';
import { confirmationOf } from '../../../token-binding.js';
import { issueHybridTokens } from '../tokens.js';
import type { ProviderDependencies } from '../../../dependencies.js';

export const meta = step({
  id: 'issue-hybrid-response',
  endpoint: 'consent',
  feature: 'hybrid-flow',
  kind: 'dispatch',
  label: 'ハイブリッドフロー: コードとトークンを発行する',
  spec: 'OIDC Core 1.0 §3.3.2.5',
  function: 'issueHybridConsentResponse',
  consumes: ['transactionId', 'transaction', 'session', 'issuer'],
  produces: ['outcome'],
  removable: false,
});

/**
 * 認可コードとトークンを発行し、認可レスポンスで返す。
 *
 * 対象は、エンドユーザーが同意したハイブリッドフローのリクエスト（`response_type` が `code id_token`、`code token`、`code id_token token`）である。
 * ほかのレスポンスタイプには `undefined` を返し、あとのステップ（認可コードの発行）に任せる。
 *
 * トランザクションを終え、同意されたスコープで認可コードと ID トークンかアクセストークン（または両方）を発行し、同意とグラントを記録する。
 * トランザクションが束縛の確認（`cnf`。DPoP の `dpop_jkt`、RFC 9449 §10）を持てば、それを認可コードに引き継ぐ。
 * 機能のどれかがブラウザのセッションをクライアントに示すときは、ID トークンに `sid`（`idTokenSidOf()`）を入れる。
 * 成功の認可レスポンスには、機能が足すパラメーターと Cookie（Session Management の `session_state` など、`sessionResponseExtrasOf()`）も加える。
 * トークンの発行が `AuthorizationError` で失敗したときは、同意とグラントを記録せず、そのエラーを認可レスポンスで返す。
 * エラーの認可レスポンスには、機能が足すものを加えない。
 *
 * 認可レスポンスは、トランザクションに保存したレスポンスモードで返し、保存がなければフラグメントで返す（OIDC Core 1.0 §3.3.2.5）。
 * クエリでは返さない。
 * 返す結果には、トランザクションの Cookie を消す `Set-Cookie` の値も含める。
 *
 * @throws {Error} トランザクションに保存したレスポンスモードを扱う機能が有効でないとき（`restoreResponseMode()`）。
 * @spec OIDC Core 1.0 §3.3.2.5
 * @spec RFC 9449 §10
 * @spec OIDC Front-Channel Logout 1.0 §3
 * @spec OIDC Back-Channel Logout 1.0 §2.1
 * @spec OpenID Connect Session Management 1.0 §2
 */
export async function issueHybridConsentResponse(
  deps: ProviderDependencies,
  input: {
    transactionId: string;
    transaction: AuthTransaction;
    session: AuthSessionInfo;
    issuer: string;
  },
): Promise<ConsentOutcome | undefined> {
  const { transactionId, transaction, session, issuer } = input;
  if (!isHybridResponseType(transaction.responseType)) return undefined;

  const responseMode =
    restoreResponseMode(deps, transaction as ResponseModeTransaction) ?? createFragmentResponseMode({ issuer });
  const answer = async (
    parameters: AuthorizationResponseParameters,
    cookies: readonly string[] = [],
  ): Promise<ConsentOutcome> => ({
    kind: 'authorization_response',
    response: await responseMode.respond(transaction.redirectUri, parameters),
    // トランザクションは終わったので、それを指す Cookie を消す。
    cookies: [buildClearedTransactionCookie(), ...cookies],
  });

  const responseParams = await completeAuthTransaction(transactionId, transaction, deps.transactionStore);
  // 要求されたスコープを、このエンドユーザーに与えてよいものに絞る（`scopes.ts` の `resolveGrantableScopes()`）。
  // `issue-authorization-code` ステップが認可コードに対して行うのと同じ絞り込みである。
  // 取り除いたスコープはグラントに含めず、レスポンスの `scope` で実際のスコープを伝える（RFC 6749 §3.3）。
  const grantedScope = await resolveGrantableScopes(
    transaction.scope.split(' ').filter(Boolean),
    session.subject,
  );

  let issued;
  try {
    issued = await issueHybridTokens(deps, {
      responseType: transaction.responseType,
      responseParams,
      session,
      grantedScope,
      codeConfirmation: confirmationOf(transaction),
      // ログインで確立したか再利用したセッションの `sid` を入れる（Front-Channel Logout 1.0 §3、Back-Channel Logout 1.0 §2.1）。
      sid: await idTokenSidOf(session.sessionId),
    });
  } catch (error) {
    if (!(error instanceof AuthorizationError)) throw error;
    return answer({ error: error.error, error_description: error.errorDescription, state: transaction.state });
  }

  // 同意とグラントを記録し、ログインのステップから引き継いだ情報を削除する。
  // 認可コードを発行したあとに `record-consent` ステップが行うのと同じ処理である。
  await recordConsentDecision(deps, transactionId, transaction, session, issued, grantedScope);
  // 機能が成功の認可レスポンスに足すパラメーターと Cookie（Session Management 1.0 §2 の `session_state` など）を加える。
  // トークンのパラメーターを後に置くので、機能が同じ名前を返しても、トークンの値は変わらない。
  const extras = await sessionResponseExtrasOf(session.sessionId, {
    clientId: transaction.clientId,
    redirectUri: transaction.redirectUri,
  });
  return answer({ ...extras.parameters, ...issued.parameters }, extras.cookies);
}
