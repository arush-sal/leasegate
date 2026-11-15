-- +goose Up
CREATE TABLE grants (
  id                        uuid PRIMARY KEY DEFAULT uuidv7(),
  request_id                uuid NOT NULL UNIQUE REFERENCES requests (id),
  version                   integer NOT NULL DEFAULT 1 CHECK (version > 0),
  state                     text NOT NULL DEFAULT 'PLANNED' CHECK (state IN ('PLANNED', 'PREFLIGHT', 'PROVISIONING', 'INVITED', 'VERIFYING', 'ACTIVE', 'BLOCKED', 'CANCELLED', 'EXPIRED', 'REVOKING', 'VERIFY_REVOKE', 'REVOKED', 'REVOKE_OVERDUE', 'RELEASED')),
  reason_code               text CHECK (reason_code IN ('POLICY_DENIED', 'POLICY_EVALUATION_ERROR', 'PROTECTED_TERRAFORM', 'OWNERSHIP_UNKNOWN', 'EVIDENCE_STALE', 'ALREADY_HAS_ACCESS', 'SCOPE_CONFLICT', 'EXTERNAL_PREREQUISITE', 'INVITATION_PENDING', 'PROVIDER_UNAVAILABLE', 'REVOKE_PERMANENT_FAILURE', 'REVOKE_GUARD_DENIED', 'AMBIGUOUS_OWNERSHIP', 'RELEASED_SHARED', 'VERIFY_TIMEOUT', 'JOB_DEADLETTERED', 'REQUESTER_CANCELLED', 'SURRENDERED', 'ADMIN_REVOKED', 'EXPIRED', 'DRIFTED', 'WAITING_ADMIN')),
  provider                  text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  edge_key                  text NOT NULL CHECK (btrim(edge_key) <> ''),
  entitlement               jsonb NOT NULL,
  approved_duration_seconds bigint NOT NULL CHECK (approved_duration_seconds > 0),
  emergency                 boolean NOT NULL DEFAULT false,
  approved_diff_hash        text NOT NULL,
  activated_at              timestamptz,
  expires_at                timestamptz,
  early_revoked_at          timestamptz,
  early_revoked_by          uuid REFERENCES identities (id),
  early_revoke_reason       text,
  revoke_verified_at        timestamptz,
  overdue_at                timestamptz,
  created_at                timestamptz NOT NULL DEFAULT now(),
  updated_at                timestamptz NOT NULL DEFAULT now(),
  CHECK ((activated_at IS NULL) = (expires_at IS NULL)),
  CHECK (expires_at = activated_at + make_interval(secs => approved_duration_seconds)),
  CHECK (state <> 'ACTIVE' OR activated_at IS NOT NULL),
  CHECK (state <> 'REVOKED' OR revoke_verified_at IS NOT NULL),
  CHECK (NOT emergency OR approved_duration_seconds <= 3600),
  CHECK (early_revoked_at IS NULL OR (early_revoked_by IS NOT NULL AND btrim(coalesce(early_revoke_reason, '')) <> ''))
);
CREATE INDEX grants_expires_state ON grants (expires_at, state);

-- Approved scope never changes after insert (spec 8.2 invariant 1).
-- +goose StatementBegin
CREATE FUNCTION grants_scope_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.request_id IS DISTINCT FROM OLD.request_id
     OR NEW.provider IS DISTINCT FROM OLD.provider
     OR NEW.edge_key IS DISTINCT FROM OLD.edge_key
     OR NEW.entitlement IS DISTINCT FROM OLD.entitlement
     OR NEW.approved_duration_seconds IS DISTINCT FROM OLD.approved_duration_seconds
     OR NEW.emergency IS DISTINCT FROM OLD.emergency
     OR NEW.approved_diff_hash IS DISTINCT FROM OLD.approved_diff_hash THEN
    RAISE EXCEPTION 'grants: approved scope is immutable' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER grants_scope_immutable BEFORE UPDATE ON grants
  FOR EACH ROW EXECUTE FUNCTION grants_scope_immutable();

CREATE TABLE grant_plans (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  grant_id           uuid NOT NULL UNIQUE REFERENCES grants (id),
  approved_diff_hash text NOT NULL,
  diff               jsonb NOT NULL,
  preflight_evidence jsonb,
  evidence_digest    text,
  rollback           jsonb NOT NULL DEFAULT '[]',
  dependencies       jsonb NOT NULL DEFAULT '[]',
  created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE provider_assignments (
  id                      uuid PRIMARY KEY DEFAULT uuidv7(),
  provider                text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  edge_key                text NOT NULL CHECK (btrim(edge_key) <> ''),
  broker_created          boolean NOT NULL,
  state                   text NOT NULL CHECK (state IN ('OBSERVED', 'PRESENT_VERIFIED', 'REVOKING', 'REMOVED_VERIFIED', 'AMBIGUOUS')),
  removable               boolean NOT NULL DEFAULT false,
  original_snapshot       jsonb,
  original_snapshot_hash  text,
  post_state              jsonb,
  post_state_hash         text,
  provider_ids            jsonb NOT NULL DEFAULT '{}',
  created_by_operation_id uuid,
  owned_since             timestamptz,
  verified_at             timestamptz,
  lock_version            integer NOT NULL DEFAULT 1,
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  -- An observed (preexisting) edge is never owned and never removable.
  CHECK (broker_created OR NOT removable),
  CHECK (NOT broker_created OR state <> 'OBSERVED')
);
CREATE INDEX provider_assignments_provider_edge ON provider_assignments (provider, edge_key);
CREATE UNIQUE INDEX provider_assignments_live_edge ON provider_assignments (provider, edge_key) WHERE state <> 'REMOVED_VERIFIED';

CREATE TABLE grant_assignment_refs (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  grant_id      uuid NOT NULL REFERENCES grants (id),
  assignment_id uuid NOT NULL REFERENCES provider_assignments (id),
  state         text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'RELEASED')),
  released_at   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (grant_id, assignment_id),
  CHECK ((state = 'RELEASED') = (released_at IS NOT NULL))
);
CREATE INDEX grant_assignment_refs_active ON grant_assignment_refs (assignment_id) WHERE state = 'ACTIVE';

CREATE TABLE provider_operations (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  grant_id            uuid NOT NULL REFERENCES grants (id),
  assignment_id       uuid REFERENCES provider_assignments (id),
  kind                text NOT NULL CHECK (kind IN ('APPLY', 'REVOKE')),
  state               text NOT NULL DEFAULT 'INTENT' CHECK (state IN ('INTENT', 'SENT', 'CONFIRMED', 'NOT_APPLIED', 'AMBIGUOUS')),
  edge_key            text NOT NULL CHECK (btrim(edge_key) <> ''),
  expected_pre_hash   text,
  expected_post       jsonb,
  approved_diff_hash  text NOT NULL,
  river_job_id        bigint,
  provider_request_id text,
  attempts            integer NOT NULL DEFAULT 0,
  last_error          text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provider_operations_inflight ON provider_operations (updated_at) WHERE state IN ('INTENT', 'SENT');

-- +goose StatementBegin
CREATE FUNCTION provider_operations_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.grant_id IS DISTINCT FROM OLD.grant_id
     OR NEW.kind IS DISTINCT FROM OLD.kind
     OR NEW.edge_key IS DISTINCT FROM OLD.edge_key
     OR NEW.expected_pre_hash IS DISTINCT FROM OLD.expected_pre_hash
     OR NEW.expected_post IS DISTINCT FROM OLD.expected_post
     OR NEW.approved_diff_hash IS DISTINCT FROM OLD.approved_diff_hash THEN
    RAISE EXCEPTION 'provider_operations: operation identity is immutable' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER provider_operations_immutable BEFORE UPDATE ON provider_operations
  FOR EACH ROW EXECUTE FUNCTION provider_operations_immutable();

ALTER TABLE provider_assignments ADD CONSTRAINT provider_assignments_created_by_operation_fk
  FOREIGN KEY (created_by_operation_id) REFERENCES provider_operations (id);

CREATE TABLE invites (
  id                     uuid PRIMARY KEY DEFAULT uuidv7(),
  grant_id               uuid NOT NULL REFERENCES grants (id),
  provider_invitation_id text NOT NULL UNIQUE,
  state                  text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'ACCEPTED', 'CANCELLED', 'EXPIRED')),
  deadline               timestamptz NOT NULL,
  accepted_at            timestamptz,
  cancelled_at           timestamptz,
  evidence               jsonb NOT NULL DEFAULT '{}',
  created_at             timestamptz NOT NULL DEFAULT now(),
  CHECK (state <> 'ACCEPTED' OR accepted_at IS NOT NULL)
);

-- +goose Down
DROP TABLE invites;
ALTER TABLE provider_assignments DROP CONSTRAINT provider_assignments_created_by_operation_fk;
DROP TABLE provider_operations;
DROP FUNCTION provider_operations_immutable();
DROP TABLE grant_assignment_refs;
DROP TABLE provider_assignments;
DROP TABLE grant_plans;
DROP TABLE grants;
DROP FUNCTION grants_scope_immutable();
