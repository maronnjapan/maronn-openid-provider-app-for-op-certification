import { createHash } from 'node:crypto';
import type { ClientRegistration as OidcClient } from '../../generated/oidc/config.js';
import type { ClientRegistration as LogoutClient } from '../../generated/logout/config.js';
import type { ClientRegistration as FapiClient } from '../../generated/both/config.js';
import { registerClient } from '../../generated/oidc/db/clients.js';
import { registerUser } from '../../generated/oidc/db/users.js';
import { createStatementRecorder, testUserClaims } from './seed.js';
import { publicKey, secret, signingKey, type ClientCertificate, type DeploymentCredentials, type SigningJwk } from './credentials.js';
import { type Profile } from './profiles.js';

export const responseTypes = ['code', 'id_token', 'id_token token', 'code id_token', 'code token', 'code id_token token'];
export interface Target {
  profile: Profile;
  issuer: string;
  mtls?: string;
  suite: string;
}

// Fields accepted by the OIDF conformance suite for these OP test plans.
interface PlanVariant {
  server_metadata?: 'discovery';
  client_registration?: 'static_client';
  response_type?: string;
  client_auth_type?: 'mtls' | 'private_key_jwt';
  sender_constrain?: 'mtls' | 'dpop';
  openid?: 'openid_connect' | 'plain_oauth';
  authorization_request_type?: 'simple';
  grant_management?: 'disabled';
  fapi_profile?: 'fapi_client_credentials_grant' | 'plain_fapi';
  fapi_request_method?: 'signed_non_repudiation' | 'unsigned';
  fapi_response_mode?: 'jarm' | 'plain_response';
}

type StaticClient = { client_id: string; client_secret?: string };
type PlanClient = StaticClient | { client_name: string } | {
  client_id: string;
  scope: 'openid accounts' | 'accounts';
  redirect_uri: string;
  token_endpoint_auth_method: 'private_key_jwt' | 'tls_client_auth';
  jwks: { keys: SigningJwk[] };
  dpop_signing_alg: 'ES256';
};

interface PlanConfig {
  alias: string;
  description: string;
  server: { discoveryUrl: string };
  client?: PlanClient;
  client2?: PlanClient;
  client_secret_post?: StaticClient;
  resource?: { resourceUrl: string };
  mtls?: Pick<ClientCertificate, 'cert' | 'key'>;
  mtls2?: Pick<ClientCertificate, 'cert' | 'key'>;
}

export interface Plan {
  name: string;
  variant: PlanVariant;
  config: PlanConfig;
}
export type Issue = (clientId: string) => Promise<ClientCertificate>;
export type Registration = OidcClient & LogoutClient & FapiClient;

/** The plan's alias also determines its callback and logout URLs in the OIDF suite. */
export async function createPlans(target: Target, state: DeploymentCredentials, issue: Issue) {
  const { issuer, suite, profile } = target;
  const prefix = 'maronn-' + createHash('sha256').update(issuer).digest('hex').slice(0, 10);
  const plans: Plan[] = [];
  const clients: Registration[] = [];
  function plan(id: string, name: string, variant: PlanVariant) {
    const alias = prefix + '-' + id;
    const metadata = variant.openid === 'plain_oauth' ? 'oauth-authorization-server' : 'openid-configuration';
    const config: PlanConfig = {
      alias, description: 'maronn ' + id,
      server: { discoveryUrl: issuer + '/.well-known/' + metadata },
    };
    plans.push({ name, variant, config });
    return { config, base: suite + '/test/a/' + alias };
  }
  const staticClient = { server_metadata: 'discovery', client_registration: 'static_client' } as const;
  const callbacks = (base: string) => [base + '/callback', base + '/callback?dummy1=lorem&dummy2=ipsum'];
  function addClient(config: PlanConfig, key: 'client' | 'client2' | 'client_secret_post', client: Registration) {
    const client_id = client.clientId;
    if (client.clientType === 'public') {
      config[key] = { client_id };
    } else {
      client.clientSecret = state.clientSecrets[client_id] ??= secret();
      config[key] = { client_id, client_secret: client.clientSecret };
    }
    clients.push(client);
  }

  if (profile === 'oidc') {
    for (const flow of ['basic', 'implicit', 'hybrid', 'config', 'formpost-basic', 'formpost-implicit', 'formpost-hybrid']) {
      const { config, base } = plan(flow, 'oidcc-' + flow + '-certification-test-plan', flow === 'config' ? {} : staticClient);
      const redirectUris = callbacks(base);
      if (flow.endsWith('implicit')) {
        addClient(config, 'client', {
          clientId: flow + '-client', clientType: 'public', redirectUris,
          grantTypes: ['implicit'], responseTypes: responseTypes.slice(1, 3), tokenEndpointAuthMethods: ['none'],
        });
        continue;
      }
      const hybrid = flow.endsWith('hybrid');
      for (const key of ['client', 'client2', 'client_secret_post'] as const) {
        addClient(config, key, {
          clientId: flow + '-' + key, clientType: 'confidential', redirectUris,
          grantTypes: ['authorization_code', 'refresh_token', ...(hybrid ? ['implicit'] : [])],
          responseTypes: hybrid ? responseTypes.slice(3) : ['code'],
          tokenEndpointAuthMethods: [key === 'client_secret_post' ? 'client_secret_post' : 'client_secret_basic'],
        });
      }
    }
    for (const [index, response_type] of responseTypes.entries()) {
      const { config } = plan('dynamic-' + index, 'oidcc-dynamic-certification-test-plan', { response_type });
      config.client = { client_name: 'maronn-dynamic-op-client' };
      config.client2 = { client_name: 'maronn-dynamic-op-client-2' };
    }
  } else if (profile === 'logout') {
    for (const flow of ['rp-initiated-logout', 'session-management', 'frontchannel-rp-initiated-logout', 'backchannel-rp-initiated-logout']) {
      for (const [index, response_type] of responseTypes.entries()) {
        const { config, base } = plan(flow + '-' + index, 'oidcc-' + flow + '-certification-test-plan',
          { response_type, client_registration: 'static_client' });
        addClient(config, 'client', {
          clientId: flow + '-' + index, clientType: 'confidential', redirectUris: callbacks(base),
          tokenEndpointAuthMethods: ['client_secret_basic'],
          grantTypes: ['authorization_code', 'implicit', 'refresh_token'], responseTypes,
          postLogoutRedirectUris: [base + '/post_logout_redirect'],
          ...(flow.startsWith('frontchannel') ? { frontchannelLogoutUri: base + '/frontchannel_logout', frontchannelLogoutSessionRequired: true } : {}),
          ...(flow.startsWith('backchannel') ? { backchannelLogoutUri: base + '/backchannel_logout', backchannelLogoutSessionRequired: true } : {}),
        });
      }
    }
  } else {
    if (!target.mtls) throw new Error('FAPI plans require an mTLS origin');
    const jar = profile === 'jar' || profile === 'both';
    const jarm = profile === 'jarm' || profile === 'both';
    for (const mode of profile === 'sp' ? ['sp', 'cc'] : [profile]) {
      const cc = mode === 'cc';
      for (const auth of ['mtls', 'private_key_jwt'] as const) {
        for (const sender of ['mtls', 'dpop'] as const) {
          const id = [mode, auth.replaceAll('_', '-'), sender].join('-');
          const protocols = cc ? ['plain_oauth'] as const : ['openid_connect', 'plain_oauth'] as const;
          const variants = protocols.map(openid => {
            const result = plan(id + '-' + openid.replace('_', '-'),
              'fapi2-' + (jar || jarm ? 'message-signing' : 'security-profile') + '-final-test-plan', {
                client_auth_type: auth, sender_constrain: sender, openid,
                authorization_request_type: 'simple', grant_management: 'disabled',
                fapi_profile: cc ? 'fapi_client_credentials_grant' : 'plain_fapi',
                ...(jar || jarm ? {
                  fapi_request_method: jar ? 'signed_non_repudiation' : 'unsigned',
                  fapi_response_mode: jarm ? 'jarm' : 'plain_response',
                } : {}),
              });
            result.config.resource = { resourceUrl: (sender === 'mtls' ? target.mtls : issuer) + '/accounts' };
            return { ...result, openid };
          });
          for (const suffix of ['', '2']) {
            const clientId = id + '-client' + suffix;
            const key = state.clientKeys[clientId] ??= signingKey('PS256');
            const keys = [publicKey(key)];
            const method = auth === 'mtls' ? 'tls_client_auth' : 'private_key_jwt';
            let certificate: ClientCertificate | undefined;
            if (auth === 'mtls' || sender === 'mtls') {
              certificate = state.certificates[clientId];
              if (!certificate || Date.parse(certificate.expires) < Date.now() + 7 * 86400000) {
                certificate = state.certificates[clientId] = await issue(clientId);
              }
            }
            clients.push({
              clientId, clientType: 'confidential',
              redirectUris: variants.flatMap(({ base }) => suffix ? callbacks(base) : [base + '/callback']),
              tokenEndpointAuthMethods: [method],
              tlsClientAuthSubjectDn: auth === 'mtls' ? certificate!.subject : undefined,
              tlsClientCertificateBoundAccessTokens: sender === 'mtls', dpopBoundAccessTokens: sender === 'dpop',
              tokenEndpointAuthSigningAlg: auth === 'private_key_jwt' ? 'PS256' : undefined,
              idTokenSignedResponseAlg: 'ES256', requestObjectSigningAlg: jar ? 'PS256' : undefined,
              keys: { ...(auth === 'private_key_jwt' ? { private_key_jwt: { keys } } : {}), ...(jar ? { request_object: { keys } } : {}) },
              grantTypes: cc ? ['client_credentials'] : ['authorization_code', 'refresh_token'],
              scope: cc ? ['accounts'] : ['openid', 'accounts'], responseTypes: ['code'],
            });
            for (const { base, config, openid } of variants) {
              config[suffix ? 'client2' : 'client'] = {
                client_id: clientId, scope: openid === 'openid_connect' ? 'openid accounts' : 'accounts',
                redirect_uri: base + '/callback', token_endpoint_auth_method: method, jwks: { keys: [key] }, dpop_signing_alg: 'ES256',
              };
              if (certificate) config[suffix ? 'mtls2' : 'mtls'] = { cert: certificate.cert, key: certificate.key };
            }
          }
        }
      }
    }
  }
  return { clients, plans };
}

/** Use the CLI's registration helpers and a single D1 import for the whole inventory. */
export async function seedSql(clients: Registration[], state: DeploymentCredentials): Promise<string> {
  const { db, statements } = createStatementRecorder();
  for (const client of clients) await registerClient(db, client);
  for (const [sub, password] of Object.entries(state.passwords)) await registerUser(db, { ...testUserClaims(sub), password });
  return statements.join('\n') + '\n';
}
