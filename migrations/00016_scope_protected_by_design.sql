-- +goose Up
-- A scope whose parent resource (e.g. the EKS cluster) carries the protect tag on purpose:
-- silences the parent-protected warning and gauge (doctor still fails if it is requestable).
ALTER TABLE approved_provider_scopes ADD COLUMN protected_by_design boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE approved_provider_scopes DROP COLUMN protected_by_design;
