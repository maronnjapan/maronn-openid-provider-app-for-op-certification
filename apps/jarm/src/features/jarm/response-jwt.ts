import { appendAuthorizationResponse, getJwaAlgorithm, signJwt, type SigningKey } from '@maronn-openid-connect/core';

/** 応答 JWT の寿命の下限（秒）。 */
const MIN_LIFETIME_SECONDS = 5;

/**
 * 応答 JWT の寿命の上限（秒）。
 *
 * JARM §2.1: "The JWT MUST have an expiration time ... A maximum lifetime of 10
 * minutes is RECOMMENDED."
 */
const MAX_LIFETIME_SECONDS = 600;

/** 設定が省略されたときの寿命（秒）。 */
const DEFAULT_LIFETIME_SECONDS = 60;
/**
 * 有効期間が 5〜600 秒の整数でなければ例外を投げる。
 *
 * 検証するのは、レスポンスの JWT の有効期間の設定（`jarmConfig.jarmResponseLifetimeSeconds`）である。
 * 生成されたコードは `jarmConfig` の宣言の直後にこの関数を呼び、範囲外の設定では OP が起動しないようにする。
 * 上限の 600 秒は、JARM §2.1 が推奨する有効期間の最大値（10 分）である。
 *
 * @throws {Error} 5〜600 秒の整数でないとき
 * @spec JARM §2.1
 */
export function assertJarmLifetimeSeconds(value: number): void {
  if (
    !Number.isInteger(value) ||
    value < MIN_LIFETIME_SECONDS ||
    value > MAX_LIFETIME_SECONDS
  ) {
    throw new Error(
      `jarmConfig.jarmResponseLifetimeSeconds must be an integer between ${MIN_LIFETIME_SECONDS} and ${MAX_LIFETIME_SECONDS} seconds (JARM Section 2.1), got ${value}`,
    );
  }
}


/** JARM の認可応答を指定の方式で署名し、鍵が一致しなければ拒否する。 */
export async function createJarmResponseJwt(options: {
  issuer: string;
  clientId: string;
  parameters: Record<string, string | undefined>;
  signingKey: SigningKey;
  signingAlg?: 'RS256' | 'ES256';
  lifetimeSeconds?: number;
  now?: Date;
}): Promise<string> {
  const lifetimeSeconds = options.lifetimeSeconds ?? DEFAULT_LIFETIME_SECONDS;
  const issuedAtSeconds = Math.floor((options.now ?? new Date()).getTime() / 1000);

  const claims: Record<string, string | number> = {};
  for (const [name, value] of Object.entries(options.parameters)) {
    if (value !== undefined) {
      claims[name] = value;
    }
  }
  // 必須の `iss`、`aud`、`exp` を入れる（JARM §2.1）。
  // パラメータを入れた後に代入するので、同じ名前のパラメータがあっても、これらの値で上書きされる。
  claims['iss'] = options.issuer;
  claims['aud'] = options.clientId;
  claims['exp'] = issuedAtSeconds + lifetimeSeconds;

  const alg = options.signingAlg ?? 'RS256';
  if (getJwaAlgorithm(options.signingKey.privateKey) !== alg) throw new Error('Signing algorithm does not match key');
  return signJwt({ alg, kid: options.signingKey.keyId }, claims, options.signingKey.privateKey);
}

/**
 * リダイレクト URI のクエリに JWT を付けて返す。
 *
 * `responseJwt` を `response` パラメータの値としてクエリに付け、URL の文字列を返す。
 * `redirectUri` のクエリに `response` がすでにあれば、その値を置き換える。
 *
 * 付けるのは `response` パラメータだけで、`code`、`state`、`iss` をそのままクエリに付けることはしない。
 * 発行者は、JWT の `iss` クレームで示すためである。
 *
 * @throws {TypeError} `redirectUri` を `URL` として解析できないとき
 * @spec JARM §2.3.1
 */
export function buildJarmRedirectUrl(redirectUri: string, responseJwt: string): string {
  return appendAuthorizationResponse(redirectUri, new URLSearchParams({ response: responseJwt }));
}
