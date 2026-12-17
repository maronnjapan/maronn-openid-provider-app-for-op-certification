import { defineFeature } from '../feature.js';
import { authorizationServerMetadataApp } from './endpoints/authorization-server-metadata/pipeline.js';

/**
 * OAuth 2.0 Authorization Server Metadata (RFC 8414): GET
 * /.well-known/oauth-authorization-server, the same document as
 * /.well-known/openid-configuration, for every origin (CORS '*').
 */
export const oauthAuthorizationServerMetadata = defineFeature({
  id: 'oauth-authorization-server-metadata',
  routes: [
    {
      path: '/.well-known/oauth-authorization-server',
      app: authorizationServerMetadataApp,
      methods: ['GET'],
      cors: 'public',
    },
  ],
});
