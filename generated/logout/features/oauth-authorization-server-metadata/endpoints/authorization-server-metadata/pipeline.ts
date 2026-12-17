import { Hono } from 'hono';
import {
  dependenciesOf,
  sendResponse,
  type EndpointResponse,
  type ProviderDependencies,
} from '../../../../endpoints/handler.js';
import { buildDiscoveryMetadata } from './steps/build-metadata.js';
import { collectAdvertisedSigningKeys } from './steps/collect-signing-algorithms.js';
import { respondDiscovery } from './steps/respond.js';

/**
 * OAuth 2.0 Authorization Server Metadata endpoint (API layer).
 * RFC 8414 Section 3
 *
 * Each block below calls one step (one box of
 * `maronn-oidc graph --detail steps --endpoint authorization-server-metadata`):
 * the steps of the discovery endpoint, so both paths answer the same document.
 */
export const authorizationServerMetadataApp = new Hono<{ Variables: Record<string, any> }>();

authorizationServerMetadataApp.get('/', (c) => sendResponse(c, authorizationServerMetadata(dependenciesOf(c))));

/** 認可サーバーのメタデータのステップを順に呼び、メタデータを返すレスポンスの記述を返す。 */
function authorizationServerMetadata(deps: ProviderDependencies): EndpointResponse {
  // [collect-signing-algorithms] 公開する署名アルゴリズムを集める — OIDC Core 1.0 §15.1 / §5.3.2
  const { idTokenSigningKeys, userinfoSigningAlgValues } = collectAdvertisedSigningKeys(deps);

  // [build-metadata] OP のメタデータを組み立てる — OIDC Discovery 1.0 §3 / RFC 8414
  const metadata = buildDiscoveryMetadata(deps, { idTokenSigningKeys, userinfoSigningAlgValues });

  // [respond] キャッシュ可能な JSON で応答する — RFC 8414 §3.2
  return respondDiscovery(metadata);
}
