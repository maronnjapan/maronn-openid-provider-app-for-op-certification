/**
 * The dependencies the introspection feature adds for its own steps (the
 * context hook of feature.ts returns them, from resolvers.ts).
 */
import type {
  IntrospectionAccessTokenResolver,
  IntrospectionRefreshTokenResolver,
} from '@maronn-openid-connect/core';

declare module '../../dependencies.js' {
  interface ProviderDependencies {
    /** Finds the presented access token on the stores of the request. */
    introspectionAccessTokenResolver: IntrospectionAccessTokenResolver;
    /** Finds the presented refresh token on the stores of the request. */
    introspectionRefreshTokenResolver: IntrospectionRefreshTokenResolver;
  }
}
