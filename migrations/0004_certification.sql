-- Encrypted deployment backup for ephemeral CI runners. No API token is stored.
CREATE TABLE certification_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  payload TEXT NOT NULL
);
