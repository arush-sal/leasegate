-- +goose Up
-- Ownership evidence (ADR-0012): no Terraform state is ingested. A discovered
-- resource carrying the scope's protect tag is protected; otherwise only an
-- admin MANAGEABLE selection with a fresh observation makes it eligible.
CREATE TABLE approved_provider_scopes (
  id                uuid PRIMARY KEY DEFAULT uuidv7(),
  provider          text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  scope_key         text NOT NULL CHECK (btrim(scope_key) <> ''),
  external_id       text,
  status            text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'revoked')),
  approved_by       uuid REFERENCES identities (id),
  approved_at       timestamptz,
  allowed_catalogs  text[] NOT NULL DEFAULT '{}',
  protect_tag_key   text,
  protect_tag_value text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, scope_key),
  CHECK (status <> 'approved' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL
         AND btrim(coalesce(protect_tag_key, '')) <> '' AND protect_tag_value IS NOT NULL))
);

CREATE TABLE resources (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  provider      text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  key           text NOT NULL UNIQUE CHECK (btrim(key) <> ''),
  kind          text NOT NULL CHECK (kind IN ('resource', 'edge')),
  parent_keys   text[] NOT NULL DEFAULT '{}',
  provider_ids  jsonb NOT NULL DEFAULT '{}',
  lifecycle     text NOT NULL DEFAULT 'active' CHECK (lifecycle IN ('active', 'deleted')),
  metadata      jsonb NOT NULL DEFAULT '{}',
  discovered_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (kind <> 'edge' OR cardinality(parent_keys) > 0),
  CHECK (array_position(parent_keys, '') IS NULL AND array_position(parent_keys, NULL) IS NULL),
  UNIQUE (id, key, kind)
);

-- One row per discovered (non-edge) resource. The class is derived at read
-- time (internal/storage/postgres GuardStore) because freshness is
-- time-dependent: tag_protected wins; else MANAGEABLE + fresh observed_at is
-- eligible; anything else is UNKNOWN. Edges are never tagged or selected.
CREATE TABLE protected_resources (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  resource_id      uuid NOT NULL UNIQUE,
  key              text NOT NULL UNIQUE,
  resource_kind    text NOT NULL DEFAULT 'resource' CHECK (resource_kind = 'resource'),
  source           text NOT NULL CHECK (source IN ('DISCOVERY_TAG', 'ADMIN_SELECTION')),
  tag_protected    boolean NOT NULL DEFAULT false,
  tag_evidence     jsonb NOT NULL DEFAULT '{}',
  observed_at      timestamptz NOT NULL,
  admin_selection  text CHECK (admin_selection IN ('MANAGEABLE', 'EXCLUDED')),
  selected_by      uuid REFERENCES identities (id),
  selection_reason text,
  selected_at      timestamptz,
  evidence_digest  text NOT NULL,
  ttl_seconds      integer NOT NULL DEFAULT 86400 CHECK (ttl_seconds BETWEEN 1 AND 86400),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (resource_id, key, resource_kind) REFERENCES resources (id, key, kind),
  CHECK (admin_selection IS NULL OR (selected_by IS NOT NULL AND selected_at IS NOT NULL
         AND btrim(coalesce(selection_reason, '')) <> ''))
);

-- +goose Down
DROP TABLE protected_resources;
DROP TABLE resources;
DROP TABLE approved_provider_scopes;
