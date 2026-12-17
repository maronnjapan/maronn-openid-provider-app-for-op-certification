/**
 * the dependencies the dynamic-client-registration feature
 * adds for its own steps (the context hook of feature.ts returns them). The
 * hook also replaces the client resolvers of the provider, so that the
 * dynamically registered clients and their keys resolve after the configured
 * ones.
 */
import type { DynamicClientRegistrationConfig } from './config.js';
import type { DynamicallyRegisteredClientStore } from './store.js';

declare module '../../dependencies.js' {
  interface ProviderDependencies {
    /** The clients POST /register issued (store.ts). */
    dynamicClientStore: DynamicallyRegisteredClientStore;
    /** The settings of config.ts, extended by the `dynamicClientRegistration` option. */
    dynamicClientRegistrationConfig: DynamicClientRegistrationConfig;
  }
}
