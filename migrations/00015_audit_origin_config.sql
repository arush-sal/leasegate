-- +goose Up
-- Declarative scopes file (leasegate migrate, LEASEGATE_SCOPES_FILE) audits as origin 'config'.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_origin_check,
  ADD CONSTRAINT audit_events_origin_check CHECK (origin IN ('web', 'api', 'worker', 'reconciler', 'detector', 'slack', 'jira', 'config'));

-- +goose Down
ALTER TABLE audit_events DROP CONSTRAINT audit_events_origin_check,
  ADD CONSTRAINT audit_events_origin_check CHECK (origin IN ('web', 'api', 'worker', 'reconciler', 'detector', 'slack', 'jira'));
