/**
 * The values the logout steps read from a request (the mappers of the
 * rp-initiated-logout feature). They only take values out: checking them is the
 * steps' work.
 */
import type {
  EndSessionParameter,
  EndSessionRequestInput,
  LogoutApprovalInput,
} from './endpoints/logout/outcome.js';

/**
 * GET `/logout` のリクエストから、ログアウトの要求の値を取り出して返す。
 *
 * 取り出すのは、`Cookie` ヘッダーの値と、URL のクエリにあるパラメータのすべてである。
 * 同じ名前のパラメータが複数あっても、どれも送られた順のまま残す。
 */
export function endSessionQueryRequestOf(request: Request): EndSessionRequestInput {
  return {
    cookie: request.headers.get('Cookie'),
    parameters: Array.from(new URL(request.url).searchParams, ([name, value]) => ({ name, value })),
  };
}

/**
 * POST `/logout` のリクエストから、ログアウトの要求の値を取り出して返す。
 *
 * 取り出すのは、`Cookie` ヘッダーの値と、フォームの本文にある文字列のフィールドである。
 * URL のクエリは読まない。
 * フォームの本文は一度だけ読む。
 * 同じ名前のフィールドが複数あれば最後の値だけを残し、最後の値がファイルのフィールドは含めない。
 * 本文をフォームとして読めないときは、パラメータを空にする。
 */
export async function endSessionFormRequestOf(request: Request): Promise<EndSessionRequestInput> {
  const form = await request.formData().catch(() => null);
  const lastValues = new Map<string, string | File>();
  for (const [name, value] of form?.entries() ?? []) {
    lastValues.set(name, value);
  }
  const parameters: EndSessionParameter[] = [];
  for (const [name, value] of lastValues) {
    if (typeof value === 'string') parameters.push({ name, value });
  }
  return { cookie: request.headers.get('Cookie'), parameters };
}

/**
 * POST `/logout/approve` のリクエストから、確認画面の承認の値を取り出して返す。
 *
 * 取り出すのは、`Cookie` ヘッダーの値と、フォームの `csrf_token` である。
 * フォームの本文は一度だけ読む。
 * 本文をフォームとして読めないときは、`csrf_token` を空文字列にする。
 */
export async function logoutApprovalOf(request: Request): Promise<LogoutApprovalInput> {
  const form = await request.formData().catch(() => null);
  return {
    cookie: request.headers.get('Cookie'),
    csrfToken: formFieldOf(form, 'csrf_token'),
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
