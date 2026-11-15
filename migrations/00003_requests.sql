-- +goose Up
CREATE TABLE requests (
  id                 uuid PRIMARY KEY DEFAULT uuidv7(),
  version            integer NOT NULL DEFAULT 1 CHECK (version > 0),
  requester_id       uuid NOT NULL REFERENCES identities (id),
  beneficiary_id     uuid NOT NULL REFERENCES identities (id),
  source_channel     text NOT NULL CHECK (source_channel IN ('web', 'api', 'slack', 'jira')),
  external_event_id  text,
  provider           text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  edge_key           text NOT NULL CHECK (btrim(edge_key) <> ''),
  entitlement        jsonb NOT NULL,
  scope_hash         text NOT NULL,
  duration_seconds   bigint NOT NULL CHECK (duration_seconds > 0),
  reason             text NOT NULL DEFAULT '',
  emergency          boolean NOT NULL DEFAULT false,
  status             text NOT NULL CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'TIMED_OUT', 'CANCELLED', 'BLOCKED')),
  status_reason      text,
  required_approvers text[] NOT NULL DEFAULT '{}',
  decision_id        uuid,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (source_channel, external_event_id),
  CHECK (NOT emergency OR duration_seconds <= 3600)
);
CREATE INDEX requests_status_created ON requests (status, created_at);
CREATE INDEX requests_requester ON requests (requester_id);

-- +goose StatementBegin
CREATE FUNCTION requests_scope_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.requester_id IS DISTINCT FROM OLD.requester_id
     OR NEW.beneficiary_id IS DISTINCT FROM OLD.beneficiary_id
     OR NEW.provider IS DISTINCT FROM OLD.provider
     OR NEW.edge_key IS DISTINCT FROM OLD.edge_key
     OR NEW.entitlement IS DISTINCT FROM OLD.entitlement
     OR NEW.scope_hash IS DISTINCT FROM OLD.scope_hash THEN
    RAISE EXCEPTION 'requests: requested scope is immutable' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER requests_scope_immutable BEFORE UPDATE ON requests
  FOR EACH ROW EXECUTE FUNCTION requests_scope_immutable();

CREATE TABLE approvals (
  id                        uuid PRIMARY KEY DEFAULT uuidv7(),
  request_id                uuid NOT NULL UNIQUE REFERENCES requests (id),
  approver_id               uuid NOT NULL REFERENCES identities (id),
  decision                  text NOT NULL CHECK (decision IN ('APPROVE', 'REJECT')),
  request_version           integer NOT NULL,
  approved_duration_seconds bigint,
  rejection_reason          text,
  decision_id               uuid,
  policy_revision           text NOT NULL,
  decided_at                timestamptz NOT NULL DEFAULT now(),
  CHECK (decision <> 'REJECT' OR btrim(coalesce(rejection_reason, '')) <> ''),
  CHECK (decision <> 'APPROVE' OR coalesce(approved_duration_seconds, 0) > 0)
);

CREATE TABLE idempotency_keys (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  actor_id        uuid NOT NULL REFERENCES identities (id),
  idempotency_key text NOT NULL CHECK (btrim(idempotency_key) <> ''),
  operation_type  text NOT NULL,
  request_hash    text NOT NULL,
  response_status integer,
  response_body   jsonb,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  UNIQUE (actor_id, idempotency_key, operation_type)
);

-- +goose Down
DROP TABLE idempotency_keys;
DROP TABLE approvals;
DROP TABLE requests;
DROP FUNCTION requests_scope_immutable();
