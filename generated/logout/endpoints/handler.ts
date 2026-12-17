/**
 * What a handler of the provider needs from the framework, in one place.
 *
 * A pipeline registers its handler with the router, takes the dependencies
 * out of the request context (dependenciesOf(); the authorization endpoint
 * also takes the values of the edge, edgeOf()), runs its steps with them
 * and the values of the Request, and turns the EndpointResponse the steps
 * return into the response of the framework (sendResponse()). These are the
 * only places a pipeline touches the request context: the steps and
 * everything below them take typed dependencies and values, and return
 * values.
 *
 * The functions take the part of the context they use as a structural type,
 * so the same code runs on Hono and on the WebRouter of the Express and
 * Fastify output.
 */
import type { ProviderDependencies } from '../dependencies.js';
import type { ProviderEdge } from '../edge.js';
import type { EndpointResponse, ResponseHeaders } from './response.js';

export type { ProviderDependencies } from '../dependencies.js';
export type { ProviderEdge } from '../edge.js';
export type { EndpointResponse, ResponseHeaders } from './response.js';
export type { TokenBinding } from '../token-binding.js';

/** The request context key setRequestContext() (app.ts) puts the dependencies under. */
export const PROVIDER_DEPENDENCIES_KEY = 'provider';

/** The request context key setRequestContext() (app.ts) puts the values of the edge under. */
export const PROVIDER_EDGE_KEY = 'providerEdge';

/** The part of the request context dependenciesOf() reads. */
export interface DependenciesContext {
  get(key: typeof PROVIDER_DEPENDENCIES_KEY): unknown;
}

/** The part of the request context edgeOf() reads. */
export interface EdgeContext {
  get(key: typeof PROVIDER_EDGE_KEY): unknown;
}

/** The part of the request context sendResponse() writes the response with. */
export interface ResponseContext {
  header(name: string, value: string): void;
  // The status is a number here; Hono narrows it to the codes of its own union.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json(data: unknown, status?: any): Response;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  body(data: string | null, status?: any): Response;
}

/**
 * リクエストコンテキストから、OP の依存を取り出して返す。
 *
 * 返すのは、`setRequestContext()`（`app.ts`）がリクエストごとに組み立てて入れたオブジェクトである。
 * ハンドラーはこれを一度だけ呼び、同じオブジェクトをどのステップにも渡す。
 */
export function dependenciesOf(c: DependenciesContext): ProviderDependencies {
  return c.get(PROVIDER_DEPENDENCIES_KEY) as ProviderDependencies;
}

/**
 * リクエストコンテキストから、縁に置く値を取り出して返す。
 *
 * 返すのは、`setRequestContext()`（`app.ts`）が依存とは別に入れたオブジェクトである（`edge.ts`）。
 * リクエストを読む関数を持つので、ステップには渡さず、縁のマッパーにだけ渡す。
 */
export function edgeOf(c: EdgeContext): ProviderEdge {
  return c.get(PROVIDER_EDGE_KEY) as ProviderEdge;
}

/**
 * レスポンスの記述から、フレームワークのレスポンスを作って返す。
 *
 * ヘッダーは `responseHeaders`（途中のステップが決めたもの。`DPoP-Nonce` など）、`response.headers` の順に付けるので、同じ名前なら `response.headers` の値になる。
 * ボディは、`text` があればそのまま、なければ `body` を JSON にし、どちらもなければ空にする。
 *
 * レスポンスは必ず `c.header()` と `c.json()` / `c.body()` で作る。
 * `new Response()` を返すと、CORS のミドルウェアが `c.header()` で付けたヘッダーが落ちるためである。
 */
export function sendResponse(
  c: ResponseContext,
  response: EndpointResponse,
  responseHeaders: ResponseHeaders = {},
): Response {
  for (const [name, value] of Object.entries(responseHeaders)) {
    c.header(name, value);
  }
  for (const [name, value] of Object.entries(response.headers ?? {})) {
    c.header(name, value);
  }
  if (response.text !== undefined) {
    return c.body(response.text, response.status);
  }
  if (response.body === undefined) {
    return c.body(null, response.status);
  }
  return c.json(response.body, response.status);
}
