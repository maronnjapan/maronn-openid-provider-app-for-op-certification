/** SIGNING_KEY contains a private JWK or an ordered key set, active key first. */
import {
  extractAlgorithmParamsFromJwk,
  type SigningKey,
  type SigningKeyProvider,
} from '@maronn-openid-connect/core';

type PrivateJwk = JsonWebKey & { kid?: string };

const PUBLIC_JWK_MEMBERS = ['kty', 'use', 'alg', 'kid', 'n', 'e', 'crv', 'x', 'y'] as const;

/** Keep only public members, so the private key can never leak through the JWKS endpoint. */
function toPublicJwk(jwk: PrivateJwk): SigningKey['publicJwk'] {
  const publicJwk: Record<string, unknown> = {};
  for (const member of PUBLIC_JWK_MEMBERS) {
    if (typeof jwk[member] === 'string') publicJwk[member] = jwk[member];
  }
  return publicJwk as SigningKey['publicJwk'];
}

async function importSigningKey(jwk: PrivateJwk): Promise<SigningKey> {
  if (typeof jwk.kid !== 'string' || jwk.kid === '') {
    throw new Error('SIGNING_KEY must have a kid');
  }
  const publicJwk = toPublicJwk(jwk);
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    extractAlgorithmParamsFromJwk(publicJwk),
    false,
    ['sign'],
  );
  return { privateKey, publicJwk, keyId: jwk.kid };
}

/**
 * secret: the value of the SIGNING_KEY binding. The imported key is kept for
 * the life of the isolate: a new secret value only arrives with a new
 * deployment version, which starts new isolates. Only the imported value is
 * shared between requests, never an in-flight promise (on Workers a promise
 * belongs to the request that created it).
 */
export function createSigningKeyProvider(secret: string | undefined): SigningKeyProvider {
  let imported: SigningKey[] | undefined;
  return {
    async getSigningKeys() {
      if (!secret) throw new Error('SIGNING_KEY is not set');
      if (!imported) {
        const value = JSON.parse(secret);
        imported = await Promise.all((Array.isArray(value) ? value : [value]).map(importSigningKey));
      }
      return imported;
    },
  };
}
