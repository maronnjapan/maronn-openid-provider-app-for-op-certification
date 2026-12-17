/**
 * The values the login steps read from a request (the mappers of the login
 * screen). They only take values out: checking them is the steps' work.
 */
import type { LoginRequestInput, LoginSubmission } from './screen.js';

/**
 * GET `/login` のリクエストから、ログイン画面の表示に使う値を取り出して返す。
 *
 * 取り出すのは、`Cookie` ヘッダーの値と、URL のクエリにある `transaction_id` の値のすべてである。
 */
export function loginRequestOf(request: Request): LoginRequestInput {
  return {
    cookie: request.headers.get('Cookie'),
    urlTransactionIds: new URL(request.url).searchParams.getAll('transaction_id'),
  };
}

/**
 * POST `/login` のリクエストから、ログインフォームの送信の値を取り出して返す。
 *
 * 取り出すのは、`loginRequestOf()` の値、フォームの送信元を示す `Origin` と `Sec-Fetch-Site` のヘッダーの値、フォームの `transaction_id`、`csrf_token`、`username`、`password` である。
 * フォームの本文は一度だけ読む。
 * 本文をフォームとして読めないときは、どのフィールドも空文字列にする。
 */
export async function loginSubmissionOf(request: Request): Promise<LoginSubmission> {
  const form = await request.formData().catch(() => null);
  return {
    ...loginRequestOf(request),
    origin: request.headers.get('Origin'),
    secFetchSite: request.headers.get('Sec-Fetch-Site'),
    transactionId: formFieldOf(form, 'transaction_id'),
    csrfToken: formFieldOf(form, 'csrf_token'),
    username: formFieldOf(form, 'username'),
    password: formFieldOf(form, 'password'),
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
