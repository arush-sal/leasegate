-- +goose Up
CREATE TABLE identities (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  issuer           text NOT NULL CHECK (btrim(issuer) <> ''),
  subject          text NOT NULL CHECK (btrim(subject) <> ''),
  upstream_subject text,
  connector_id     text NOT NULL,
  email            text NOT NULL,
  email_history    jsonb NOT NULL DEFAULT '[]',
  verified_domain  text,
  status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (issuer, subject)
);

CREATE TABLE identity_mappings (
  id                      uuid PRIMARY KEY DEFAULT uuidv7(),
  identity_id             uuid NOT NULL REFERENCES identities (id),
  provider                text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  provider_principal_id   text NOT NULL CHECK (btrim(provider_principal_id) <> ''),
  provider_principal_name text,
  verification_method     text NOT NULL,
  reviewer_id             uuid REFERENCES identities (id),
  proof_at                timestamptz,
  status                  text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'revoked')),
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  CHECK (status <> 'active' OR proof_at IS NOT NULL)
);
CREATE UNIQUE INDEX identity_mappings_live_principal ON identity_mappings (provider, provider_principal_id) WHERE status = 'active';
CREATE UNIQUE INDEX identity_mappings_live_identity ON identity_mappings (identity_id, provider) WHERE status = 'active';

-- +goose Down
DROP TABLE identity_mappings;
DROP TABLE identities;
