-- +goose Up
-- Archive of River `discarded` jobs before River's cleaner deletes them
-- (ADR-0004 item 6). River's own tables come from rivermigrate, not goose.
CREATE TABLE job_dead_letters (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  river_job_id    bigint NOT NULL UNIQUE,
  kind            text NOT NULL,
  args            jsonb NOT NULL,
  errors          jsonb NOT NULL DEFAULT '[]',
  finalized_at    timestamptz,
  archived_at     timestamptz NOT NULL DEFAULT now(),
  acknowledged_by uuid REFERENCES identities (id),
  acknowledged_at timestamptz,
  CHECK ((acknowledged_by IS NULL) = (acknowledged_at IS NULL))
);

-- +goose Down
DROP TABLE job_dead_letters;
