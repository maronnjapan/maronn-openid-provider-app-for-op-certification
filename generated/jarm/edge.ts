/**
 * What the provider keeps at the edge: the values that read the request of
 * the framework, which the steps must not take.
 *
 * app.ts builds it once per request next to the dependencies and puts it on
 * the request context; a handler reads it with edgeOf() (endpoints/handler.ts).
 * Only the authorization endpoint takes it: its mapper
 * (endpoints/authorize/request.ts) uses customSessionRequestInputOf to build
 * what the session resolver reads.
 */
import type { CustomSessionRequestInput } from './session.js';
import type { Awaitable, ProviderStores } from './store.js';

export interface ProviderEdge {
  /**
   * Take the members an app added to SessionRequestInput (session.ts) out of
   * the request. Without added members it returns an empty object.
   */
  customSessionRequestInputOf: (request: Request) => CustomSessionRequestInput;
}

/**
 * The option of createApp() / applyOidc() that supplies
 * ProviderEdge.customSessionRequestInputOf: required once an app has added a
 * member to SessionRequestInput, and not needed before that.
 */
export type SessionRequestInputOption = keyof CustomSessionRequestInput extends never
  ? unknown
  : { customSessionRequestInputOf: ProviderEdge['customSessionRequestInputOf'] };

/**
 * The stores of a request, built from the request context of the framework:
 * the function form of the `storage` option of createApp() / applyOidc().
 * It reads the values of the runtime (a binding, a connection), so it stays
 * at the edge and the steps only see the stores it returns.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type ProviderStoresFactory = (context: any) => Awaitable<ProviderStores>;
