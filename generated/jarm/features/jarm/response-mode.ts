/**
 * the JWT Secured Authorization Response Mode, as the
 * authorization endpoint answers in it.
 *
 * The authorization response parameters (code and state, or the error
 * members) become claims of one signed JWT, delivered as the single `response`
 * query parameter (JARM §2.3.1). The JWT's iss claim identifies the issuer, so
 * no plain iss parameter is added.
 */
import { selectSigningKeyByAlg, type SigningKey } from '@maronn-openid-connect/core';
import { buildJarmRedirectUrl, createJarmResponseJwt } from './response-jwt.js';
import type {
  AuthorizationResponseMode,
  AuthorizationResponseModeHandler,
} from '../../endpoints/authorize/response-mode.js';
import { contribute } from '../../endpoints/step.js';
import { jarmConfig } from './config.js';
import type { ProviderDependencies } from '../../dependencies.js';

/**
 * What JARM adds to the build-authorization-response box of the consent
 * endpoint: the response it restores can be the signed JWT of JARM §2.3.1.
 */
export const contribution = contribute({
  endpoint: 'consent',
  step: 'build-authorization-response',
  feature: 'jarm',
  spec: 'JARM §2.3.1',
});

/** The name the transaction stores: the query.jwt mode (its `jwt` shorthand is answered the same way). */
export const JARM_RESPONSE_MODE_NAME = 'query.jwt';

/**
 * `query.jwt` のレスポンスモードを作って返す。
 *
 * 作ったレスポンスモードの `respond()` は、認可レスポンスのパラメータをクレームにした JWT を `signingKey` で署名し、その JWT をクエリの `response` に付けたリダイレクト URI へのリダイレクトを返す（JARM §2.3.1）。
 * 発行者は JWT の `iss` クレームで示すので、`iss` パラメータは付けない。
 * JWT の `aud` はクライアントで、有効期間は `jarmConfig.jarmResponseLifetimeSeconds` 秒である。
 * 署名方式と鍵の選択に同じ設定を使う。
 *
 * @spec JARM §2.3.1
 */
export function jarmResponseMode(input: {
  issuer: string;
  clientId: string;
  signingKey: SigningKey;
}): AuthorizationResponseMode {
  return {
    name: JARM_RESPONSE_MODE_NAME,
    async respond(redirectUri, parameters) {
      // 署名した JWT をクエリに付けたリダイレクト URI を作る（JARM §2.3.1）。
      const location = buildJarmRedirectUrl(
        redirectUri,
        await createJarmResponseJwt({
          issuer: input.issuer,
          clientId: input.clientId,
          parameters,
          signingKey: input.signingKey,
          signingAlg: jarmConfig.signingAlg,
          lifetimeSeconds: jarmConfig.jarmResponseLifetimeSeconds,
        }),
      );
      return { method: 'redirect', location };
    },
  };
}

/**
 * 公開した署名方式で JARM に署名できる鍵を選び、なければ例外を投げる。
 */
export function selectJarmSigningKey(deps: Pick<ProviderDependencies, 'signingKeys'>): SigningKey {
  return selectSigningKeyByAlg(deps.signingKeys, jarmConfig.signingAlg);
}

/**
 * The JARM response mode of a stored transaction: /consent answers in it when
 * the authorization request asked for response_mode=query.jwt (JARM §2.3).
 */
export const jarmResponseModeHandler: AuthorizationResponseModeHandler = {
  names: [JARM_RESPONSE_MODE_NAME],
  restore(deps, { clientId, issuer }) {
    return jarmResponseMode({ issuer, clientId, signingKey: selectJarmSigningKey(deps) });
  },
};
