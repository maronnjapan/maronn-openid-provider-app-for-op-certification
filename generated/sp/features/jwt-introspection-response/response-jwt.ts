import { getJwaAlgorithm, signJwt, type SigningKey, type IntrospectionResponse } from '@maronn-openid-connect/core';

/**
 * RFC 9701 §5 REQUIRED: 応答 JWT の `typ` JOSE ヘッダ。
 *
 * cross-JWT confusion（§8.1: イントロスペクション JWT をアクセストークンや
 * ID トークンとして流用する攻撃）対策の要であり、RS は検証時にこの値を
 * 確認しなければならない。
 */
export const TOKEN_INTROSPECTION_JWT_TYP = 'token-introspection+jwt';

/** RFC 9701 の照会応答を指定の方式で署名し、鍵が一致しなければ拒否する。 */
export async function createIntrospectionResponseJwt(options: {
  issuer: string;
  audience: string;
  introspection: IntrospectionResponse;
  signingKey: SigningKey;
  signingAlg?: 'RS256' | 'ES256';
  now?: Date;
}): Promise<string> {
  const issuedAtSeconds = Math.floor((options.now ?? new Date()).getTime() / 1000);

  // クレームは、必須の `iss`、`aud`、`iat`（RFC 9701 §5）と `token_introspection` だけにする。
  // RFC 7662 のメンバーは `token_introspection` の中に入れ、トップレベルには展開しない（RFC 9701 §8.1）。
  const claims: Record<string, unknown> = {
    iss: options.issuer,
    aud: options.audience,
    iat: issuedAtSeconds,
    token_introspection: options.introspection,
  };

  const alg = options.signingAlg ?? 'RS256';
  if (getJwaAlgorithm(options.signingKey.privateKey) !== alg) throw new Error('Signing algorithm does not match key');
  return signJwt({ typ: TOKEN_INTROSPECTION_JWT_TYP, alg, kid: options.signingKey.keyId }, claims, options.signingKey.privateKey);
}
