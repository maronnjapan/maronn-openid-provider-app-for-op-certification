/**
 * The values the consent steps read from a request (the mappers of the
 * consent screen). They only take values out: checking them is the steps'
 * work.
 */
import type { ConsentRequestInput, ConsentSubmission } from './screen.js';

/**
 * GET `/consent` のリクエストから、同意画面の表示に使う値を取り出して返す。
 *
 * 取り出すのは、`Cookie` ヘッダーの値と、URL のクエリにある `transaction_id` の値のすべてである。
 */
export function consentRequestOf(request: Request): ConsentRequestInput {
  return {
    cookie: request.headers.get('Cookie'),
    urlTransactionIds: new URL(request.url).searchParams.getAll('transaction_id'),
  };
}

/**
 * POST `/consent` のリクエストから、同意フォームの送信の値を取り出して返す。
 *
 * 取り出すのは、`consentRequestOf()` の値、フォームの送信元を示す `Origin` と `Sec-Fetch-Site` のヘッダーの値、フォームの `transaction_id`、`csrf_token`、`action` である。
 * フォームの本文は一度だけ読む。
 * 本文をフォームとして読めないときは、どのフィールドも空文字列にする。
 */
export async function consentSubmissionOf(request: Request): Promise<ConsentSubmission> {
  const form = await request.formData().catch(() => null);
  return {
    ...consentRequestOf(request),
    origin: request.headers.get('Origin'),
    secFetchSite: request.headers.get('Sec-Fetch-Site'),
    transactionId: formFieldOf(form, 'transaction_id'),
    csrfToken: formFieldOf(form, 'csrf_token'),
    action: formFieldOf(form, 'action'),
  };
}

/**
 * フォームのフィールドの値を文字列で返す。
 *
 * 同じ名前のフィールドが複数あれば最後の値を返す。
 * フィールドがないとき、値がファイルのときは空文字列を返す。
 */
function formFieldOf(form: FormData | null, name: string): string {
  const value = form?.getAll(name).at(-1);
  return typeof value === 'string' ? value : '';
}
