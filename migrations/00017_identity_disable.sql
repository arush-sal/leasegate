-- +goose Up
-- rc.6 end-all: who disabled an identity, when and why (status 'disabled' already exists).
-- Re-enabling clears these; the audit chain keeps the history.
ALTER TABLE identities
  ADD COLUMN disabled_at     timestamptz,
  ADD COLUMN disabled_by     uuid REFERENCES identities (id),
  ADD COLUMN disabled_reason text;

-- +goose Down
ALTER TABLE identities DROP COLUMN disabled_reason, DROP COLUMN disabled_by, DROP COLUMN disabled_at;
