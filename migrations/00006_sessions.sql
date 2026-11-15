-- +goose Up
-- Only SHA-256 hashes of session and CSRF tokens are stored (ADR-0010, W2).
CREATE TABLE sessions (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  token_hash          bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  csrf_hash           bytea NOT NULL CHECK (length(csrf_hash) = 32),
  identity_id         uuid NOT NULL REFERENCES identities (id),
  roles               text[] NOT NULL DEFAULT '{}' CHECK (roles <@ ARRAY['requester', 'approver', 'admin', 'auditor', 'self_approver']),
  groups              text[] NOT NULL DEFAULT '{}',
  groups_verified_at  timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at        timestamptz NOT NULL DEFAULT now(),
  idle_expires_at     timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at          timestamptz,
  CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX sessions_identity ON sessions (identity_id);

CREATE TABLE auth_requests (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  token_hash bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  state      text NOT NULL,
  nonce      text NOT NULL,
  verifier   text NOT NULL,
  return_to  text NOT NULL DEFAULT '/',
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE auth_requests;
DROP TABLE sessions;
