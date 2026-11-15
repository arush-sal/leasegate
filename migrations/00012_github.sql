-- +goose Up
-- Phase 4 (GH-002, GH-005/006, GH-012). A GitHub org scope (provider 'github',
-- scope_key = github.OrgKey) is inserted 'pending' by worker discovery with
-- the GitHub App installation id as external_id, and becomes 'approved' only
-- by an admin, who supplies the org config (github.OrgConfig JSON). Only
-- github scopes have one, and an approved github scope must, with an
-- installation id.
ALTER TABLE approved_provider_scopes
  ADD COLUMN github_config jsonb CHECK (github_config IS NULL OR jsonb_typeof(github_config) = 'object'),
  ADD CONSTRAINT approved_provider_scopes_github_config CHECK (
    (provider = 'github' OR github_config IS NULL) AND
    (provider <> 'github' OR status <> 'approved' OR
     (github_config IS NOT NULL AND btrim(coalesce(external_id, '')) <> '')));

-- One-time OAuth link states for binding the signed-in identity to an
-- authenticated GitHub account. Only the SHA-256 of the state is stored; a
-- row is consumed (deleted) by the completing request.
CREATE TABLE github_link_states (
  state_hash    text PRIMARY KEY CHECK (btrim(state_hash) <> ''),
  identity_id   uuid NOT NULL REFERENCES identities (id),
  code_verifier text NOT NULL CHECK (btrim(code_verifier) <> ''),
  expires_at    timestamptz NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at)
);
CREATE INDEX github_link_states_expires ON github_link_states (expires_at);

-- +goose Down
DROP TABLE github_link_states;
ALTER TABLE approved_provider_scopes
  DROP CONSTRAINT approved_provider_scopes_github_config,
  DROP COLUMN github_config;
