/**
 * The script of the logout page that opens the front-channel logout URIs of the
 * clients (OIDC Front-Channel Logout 1.0 §3) and then returns to the
 * post_logout_redirect_uri (RP-Initiated Logout 1.0 §3). The Hono view
 * (views.tsx) and the Next.js screen (screens.ts of the logout route) put the
 * same script into their page, and both logout endpoints pass the redirect
 * target through scriptRedirectTargetOf() before the page gets it.
 */

/**
 * The schemes the logout page never navigates to by script or by link: the
 * same set as core's validateRegisteredRedirectUris() rejects for a
 * redirect_uri (OAuth 2.0 Security BCP, RFC 8252 §8.5), as URL.protocol
 * writes them (lowercase, with the colon).
 */
const SCRIPT_UNSAFE_SCHEMES = new Set(['javascript:', 'data:', 'file:', 'vbscript:', 'blob:']);

/**
 * ログアウトの画面がスクリプトとリンクで移ってよい戻り先なら `location` を、移ってはならないなら `undefined` を返す。
 *
 * `location` を `URL` で読み、スキームが `javascript:`、`data:`、`file:`、`vbscript:`、`blob:` のどれかか、`URL` で読めないときに `undefined` を返す。
 * スキームの組は、core の `validateRegisteredRedirectUris()` が `redirect_uri` に禁じる危険なスキームと同じである（OAuth 2.0 Security BCP、RFC 8252 §8.5）。
 * `javascript:` の戻り先を `location.replace()` やリンクに置くと、そのスクリプトが OP のオリジンで動くからである。
 * 302 の `Location` ヘッダーなら、ブラウザは `javascript:` の URL へ移らないので、この確かめは要らない。
 * `POST /register` は危険なスキームの `post_logout_redirect_uris` を断るが、設定やデータベースで登録したクライアントの値は確かめられていないので、画面に渡す前にここで確かめる。
 * スキームは先頭の文字列ではなく `URL` の `protocol` で比べるので、前後の空白やスキームの中のタブで比較をすり抜けない。
 * `com.example.app:/logout` のようなネイティブアプリの独自スキームは、危険なスキームではないので `location` を返す。
 *
 * @spec RP-Initiated Logout 1.0 §3
 * @spec OAuth 2.0 Security BCP
 * @spec RFC 8252 §8.5
 */
export function scriptRedirectTargetOf(location: string): string | undefined {
  let protocol: string;
  try {
    protocol = new URL(location).protocol;
  } catch {
    return undefined;
  }
  return SCRIPT_UNSAFE_SCHEMES.has(protocol) ? undefined : location;
}

/**
 * ウィンドウの `load` か 5 秒後の早いほうで、一度だけ `redirectTo` へ移るスクリプトの `<script>` 要素を、HTML の文字列で返す。
 *
 * ウィンドウの `load` は、ページの中の iframe を読み終えてから起きるので、RP のログアウトの URI を開いてから戻せる（RP-Initiated Logout 1.0 §3 は、RP に知らせ終えてから戻すとしている）。
 * 5 秒で待つのをやめるのは、応答しない RP がいても、エンドユーザーをこの画面に留めないためである。
 * 移るのは `location.replace()` で、ブラウザの履歴にこの画面を残さない。
 * meta refresh と `Refresh` ヘッダーは使わない。OIDF Conformance Suite のブラウザ（HtmlUnit）が、その URL を小文字にして `state` を変えてしまうからである。
 *
 * `redirectTo` は `JSON.stringify()` で JavaScript の文字列にし、`<`、`>`、`&`、U+2028、U+2029 を `\u` のエスケープに置き換えてから埋め込む。
 * そのため、URI の文字で `<script>` 要素が閉じたり、スクリプトが壊れたりしない。
 * スクリプトは、古いブラウザ（HtmlUnit を含む）でも動くように ES5 の構文だけで書く。
 *
 * @spec RP-Initiated Logout 1.0 §3
 * @spec OIDC Front-Channel Logout 1.0 §3
 */
export function postLogoutRedirectScript(redirectTo: string): string {
  const target = JSON.stringify(redirectTo)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
  return (
    '<script>(function () {' +
    ' var done = false;' +
    ' function go() { if (done) { return; } done = true; window.location.replace(' + target + '); }' +
    " window.addEventListener('load', go);" +
    ' window.setTimeout(go, 5000);' +
    ' })();</script>'
  );
}
