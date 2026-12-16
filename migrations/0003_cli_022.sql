-- Upgrade a populated CLI 0.13 deployment. Preserve auth rows and password hashes
-- while widening the client_auth_type CHECK. Rename both ends of the FK.
ALTER TABLE client_secrets RENAME TO previous_secrets;
ALTER TABLE client_auths RENAME TO previous_auths;

CREATE TABLE client_auths (
  id               TEXT PRIMARY KEY,
  client_id        TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
  client_auth_type VARCHAR(1000) NOT NULL
    CHECK (client_auth_type IN ('client_secret_basic', 'client_secret_post', 'private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth')),
  UNIQUE (id, client_auth_type)
);
CREATE TABLE client_secrets (
  id               TEXT PRIMARY KEY,
  client_auth_type VARCHAR(1000) NOT NULL
    CHECK (client_auth_type IN ('client_secret_basic', 'client_secret_post')),
  secret           VARCHAR(5000) NOT NULL,
  FOREIGN KEY (id, client_auth_type)
    REFERENCES client_auths (id, client_auth_type) ON DELETE CASCADE
);
INSERT INTO client_auths SELECT * FROM previous_auths;
INSERT INTO client_secrets SELECT * FROM previous_secrets;
DROP TABLE previous_secrets;
DROP TABLE previous_auths;

CREATE INDEX client_auths_client_id_idx ON client_auths (client_id);
ALTER TABLE clients ADD COLUMN jwks_uri VARCHAR(5000);
ALTER TABLE clients ADD COLUMN request_object_signing_alg VARCHAR(100);
ALTER TABLE clients ADD COLUMN token_endpoint_auth_signing_alg VARCHAR(100);
ALTER TABLE clients ADD COLUMN logo_uri VARCHAR(5000);
ALTER TABLE clients ADD COLUMN policy_uri VARCHAR(5000);
ALTER TABLE clients ADD COLUMN tos_uri VARCHAR(5000);
ALTER TABLE clients ADD COLUMN client_uri VARCHAR(5000);
ALTER TABLE clients ADD COLUMN payload TEXT;
CREATE TABLE client_jwks (
  id        TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
  purpose   VARCHAR(1000) NOT NULL,
  jwk       TEXT NOT NULL
);
CREATE INDEX client_jwks_client_id_purpose_idx ON client_jwks (client_id, purpose);
CREATE TABLE client_response_types (
  id            TEXT PRIMARY KEY,
  client_id     TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
  response_type VARCHAR(1000) NOT NULL
);
CREATE INDEX client_response_types_client_id_idx ON client_response_types (client_id);
CREATE TABLE client_request_uris (
  id        TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
  value     VARCHAR(5000) NOT NULL
);
CREATE INDEX client_request_uris_client_id_idx ON client_request_uris (client_id);
CREATE TABLE client_assertion_jtis (
  id         VARCHAR(100) PRIMARY KEY,
  expired_at BIGINT NOT NULL
);
CREATE TABLE federated_identities (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  provider     VARCHAR(1000) NOT NULL,
  provider_sub VARCHAR(255) NOT NULL,
  created_at   BIGINT NOT NULL,
  updated_at   BIGINT NOT NULL,
  UNIQUE (provider, provider_sub)
);
CREATE INDEX federated_identities_user_id_idx ON federated_identities (user_id);
ALTER TABLE authentication_requests ADD COLUMN response_mode VARCHAR(5000);
ALTER TABLE authentication_requests ADD COLUMN prompt VARCHAR(5000);
ALTER TABLE authentication_requests ADD COLUMN max_age BIGINT;
ALTER TABLE authentication_requests ADD COLUMN ui_locales VARCHAR(5000);
ALTER TABLE authentication_requests ADD COLUMN claims_locales VARCHAR(5000);
ALTER TABLE authentication_requests ADD COLUMN id_token_hint TEXT;
ALTER TABLE authentication_requests ADD COLUMN login_hint VARCHAR(5000);
ALTER TABLE authentication_requests ADD COLUMN acr_values VARCHAR(5000);
ALTER TABLE authentication_requests ADD COLUMN claims TEXT;
CREATE TABLE upstream_auth_requests (
  transaction_id VARCHAR(5000) PRIMARY KEY
    REFERENCES transactions (transaction_id) ON DELETE CASCADE,
  provider       VARCHAR(1000) NOT NULL,
  state          VARCHAR(5000) UNIQUE,
  nonce          VARCHAR(5000) NOT NULL UNIQUE,
  code_verifier  VARCHAR(5000)
);
CREATE TABLE browser_session_clients (
  session_id TEXT NOT NULL,
  client_id  TEXT NOT NULL,
  PRIMARY KEY (session_id, client_id)
);
CREATE TABLE feature_records (
  feature TEXT NOT NULL,
  id TEXT NOT NULL,
  payload TEXT NOT NULL,
  purge_after BIGINT,
  PRIMARY KEY (feature, id)
);
CREATE INDEX feature_records_purge_idx ON feature_records (feature, purge_after);
