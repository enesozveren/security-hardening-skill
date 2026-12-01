-- Integration API keys. Format of the key shown to the customer once: "<id>.<secret>".
CREATE TABLE api_keys (
  id          TEXT PRIMARY KEY,
  tenant_id   INTEGER NOT NULL REFERENCES tenants(id),
  key         TEXT NOT NULL,
  created_by  INTEGER NOT NULL REFERENCES users(id),
  revoked     BOOLEAN NOT NULL DEFAULT false,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE password_resets (
  id          SERIAL PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  token_hash  TEXT NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ
);

ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1;
