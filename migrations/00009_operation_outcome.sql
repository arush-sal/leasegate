-- +goose Up
-- The recorded result of an APPLY's provider call (SEC-003, Codex P1 #1). The
-- SENT marker is written before the call, so it only says a write may have
-- happened; outcome is set once Apply returned success (APPLIED or INVITED) or
-- the provider returned creation evidence bound to this operation. Only then
-- may the edge be recorded as broker-created.
ALTER TABLE provider_operations
  ADD COLUMN outcome text CHECK (outcome IN ('APPLIED', 'INVITED')),
  ADD CONSTRAINT provider_operations_outcome_apply CHECK (outcome IS NULL OR kind = 'APPLY');

-- +goose Down
ALTER TABLE provider_operations
  DROP CONSTRAINT provider_operations_outcome_apply,
  DROP COLUMN outcome;
