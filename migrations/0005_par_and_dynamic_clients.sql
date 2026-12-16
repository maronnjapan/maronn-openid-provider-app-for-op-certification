-- 0003 used the same table for PAR and dynamic client registrations.
-- Stop before changing data if an earlier installation stored another kind.
CREATE TABLE check_feature_migration (
  unsupported_rows INTEGER NOT NULL CHECK (unsupported_rows = 0)
);
INSERT INTO check_feature_migration
SELECT COUNT(*) FROM feature_records WHERE feature NOT IN ('par', 'dcr');
DROP TABLE check_feature_migration;

-- RFC 9126. Preserve both dates to the millisecond. Retain a pending request
-- through the authorization transaction, without extending request_uri validity.
CREATE TABLE IF NOT EXISTS pushed_authorization_requests (
  request_uri TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  params TEXT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  purge_after BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS pushed_authorization_requests_purge_idx
  ON pushed_authorization_requests (purge_after);

-- RFC 7591. Only dynamic registrations count towards maxRegisteredClients.
-- registration holds ClientRegistration including public keys and a secret hash.
CREATE TABLE IF NOT EXISTS dynamically_registered_clients (
  client_id TEXT PRIMARY KEY,
  registration TEXT NOT NULL
);

-- Preserve the exact dates in the JSON record and the separate cleanup deadline.
INSERT INTO pushed_authorization_requests
  (request_uri, client_id, params, created_at_ms, expires_at_ms, purge_after)
SELECT id, json_extract(payload, '$.clientId'), json_extract(payload, '$.params'),
       CAST(ROUND((julianday(json_extract(payload, '$.createdAt')) - 2440587.5) * 86400000) AS INTEGER),
       CAST(ROUND((julianday(json_extract(payload, '$.expiresAt')) - 2440587.5) * 86400000) AS INTEGER),
       purge_after
FROM feature_records WHERE feature = 'par';

INSERT INTO dynamically_registered_clients (client_id, registration)
SELECT id, payload FROM feature_records WHERE feature = 'dcr';

DROP TABLE feature_records;
