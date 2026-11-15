-- +goose Up
-- id is the server-generated decision ID recorded in audit (spec 7.3).
CREATE TABLE policy_decisions (
  id             uuid PRIMARY KEY,
  entrypoint     text NOT NULL,
  action         text NOT NULL,
  actor_id       uuid REFERENCES identities (id),
  input_evidence jsonb NOT NULL DEFAULT '{}',
  input_digest   text NOT NULL,
  bundle_sha256  text NOT NULL,
  code           text NOT NULL CHECK (code IN ('ALLOW', 'DENY', 'DENY_POLICY_ERROR')),
  allow          boolean NOT NULL,
  reasons        text[] NOT NULL DEFAULT '{}',
  eval_error     text,
  guard_result   text NOT NULL CHECK (guard_result IN ('PASS', 'DENY', 'SKIPPED')),
  guard_error    text,
  decided_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (allow = (code = 'ALLOW'))
);

ALTER TABLE requests ADD CONSTRAINT requests_decision_fk FOREIGN KEY (decision_id) REFERENCES policy_decisions (id);
ALTER TABLE approvals ADD CONSTRAINT approvals_decision_fk FOREIGN KEY (decision_id) REFERENCES policy_decisions (id);

-- Tamper-evident per-entity hash chain (internal/audit). Not tamper-proof
-- against a database superuser (off-platform checkpoints: Phase 6).
CREATE TABLE audit_events (
  id             uuid PRIMARY KEY DEFAULT uuidv7(),
  entity_type    text NOT NULL CHECK (btrim(entity_type) <> ''),
  entity_id      uuid NOT NULL,
  seq            bigint NOT NULL CHECK (seq > 0),
  actor_id       uuid REFERENCES identities (id),
  actor_kind     text NOT NULL CHECK (actor_kind IN ('user', 'admin', 'worker', 'system')),
  origin         text NOT NULL CHECK (origin IN ('web', 'api', 'worker', 'reconciler', 'detector')),
  action         text NOT NULL CHECK (btrim(action) <> ''),
  reason         text NOT NULL DEFAULT '',
  before_digest  text,
  after_digest   text,
  payload        jsonb NOT NULL DEFAULT '{}',
  decision_id    uuid REFERENCES policy_decisions (id),
  correlation_id text NOT NULL DEFAULT '',
  prev_hash      text NOT NULL,
  hash           text NOT NULL UNIQUE,
  occurred_at    timestamptz NOT NULL,
  UNIQUE (entity_type, entity_id, seq)
);
CREATE INDEX audit_events_occurred_actor ON audit_events (occurred_at, actor_id);

-- +goose StatementBegin
CREATE FUNCTION reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '%: append-only table', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION reject_mutation();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION reject_mutation();
CREATE TRIGGER policy_decisions_append_only BEFORE UPDATE OR DELETE ON policy_decisions
  FOR EACH ROW EXECUTE FUNCTION reject_mutation();
CREATE TRIGGER policy_decisions_no_truncate BEFORE TRUNCATE ON policy_decisions
  FOR EACH STATEMENT EXECUTE FUNCTION reject_mutation();

CREATE TABLE outbox (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  topic           text NOT NULL CHECK (btrim(topic) <> ''),
  key             text NOT NULL,
  payload         jsonb NOT NULL,
  state           text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'DELIVERED', 'FAILED')),
  attempts        integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  lease_owner     text,
  lease_until     timestamptz,
  retry_class     text CHECK (retry_class IN ('TRANSIENT', 'PERMANENT')),
  last_error      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  delivered_at    timestamptz,
  CHECK ((state = 'DELIVERED') = (delivered_at IS NOT NULL))
);
CREATE INDEX outbox_ready ON outbox (next_attempt_at, lease_until) WHERE state = 'PENDING';

CREATE TABLE notification_deliveries (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  outbox_id    uuid NOT NULL REFERENCES outbox (id),
  channel      text NOT NULL CHECK (channel IN ('portal', 'email', 'slack')),
  recipient_id uuid NOT NULL REFERENCES identities (id),
  template     text NOT NULL,
  attempts     integer NOT NULL DEFAULT 0,
  state        text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'DELIVERED', 'FAILED')),
  delivered_at timestamptz,
  evidence     jsonb NOT NULL DEFAULT '{}',
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (outbox_id, channel, recipient_id)
);

CREATE TABLE drift_events (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  provider            text NOT NULL CHECK (provider IN ('aws', 'eks', 'github', 'mock')),
  edge_key            text NOT NULL,
  assignment_id       uuid REFERENCES provider_assignments (id),
  kind                text NOT NULL,
  expected            jsonb,
  observed            jsonb,
  first_observed_at   timestamptz NOT NULL DEFAULT now(),
  last_observed_at    timestamptz NOT NULL DEFAULT now(),
  notification_status text NOT NULL DEFAULT 'PENDING' CHECK (notification_status IN ('PENDING', 'SENT', 'FAILED')),
  review_status       text NOT NULL DEFAULT 'OPEN' CHECK (review_status IN ('OPEN', 'REVIEWED', 'RESOLVED')),
  resolution          text,
  reviewer_id         uuid REFERENCES identities (id)
);
CREATE INDEX drift_events_open_edge ON drift_events (edge_key) WHERE review_status = 'OPEN';

-- +goose Down
DROP TABLE drift_events;
DROP TABLE notification_deliveries;
DROP TABLE outbox;
DROP TABLE audit_events;
ALTER TABLE approvals DROP CONSTRAINT approvals_decision_fk;
ALTER TABLE requests DROP CONSTRAINT requests_decision_fk;
DROP TABLE policy_decisions;
DROP FUNCTION reject_mutation();
