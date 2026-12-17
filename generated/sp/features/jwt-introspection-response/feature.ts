import { defineFeature } from '../feature.js';

/**
 * JWT Response for OAuth Token Introspection (RFC 9701): the
 * introspection endpoint answers a request whose Accept header names
 * application/token-introspection+jwt with a signed JWT, in the
 * sign-response block of the introspection pipeline. It needs the
 * introspection feature, whose endpoint carries the response. A request
 * that does not name that media type is answered exactly as before.
 */
export const jwtIntrospectionResponse = defineFeature({
  id: 'jwt-introspection-response',
  config: { introspectionSigningAlg: 'RS256' },
  discovery: (_issuer, config) => ({ introspection_signing_alg_values_supported: [config.introspectionSigningAlg] }),
});

declare module '../../config.js' {
  interface ProviderConfig {
    introspectionSigningAlg: 'RS256' | 'ES256';
  }
}
