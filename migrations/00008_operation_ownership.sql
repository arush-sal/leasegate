-- +goose Up
-- Worker ownership hardening. A lease on the operation row so exactly one actor
-- (the job or stale-operation recovery) acts on an in-flight operation at a
-- time; it expires on its own when the holder dies. At most one in-flight
-- APPLY per edge, so concurrent grants for an absent edge never both write.
ALTER TABLE provider_operations
  ADD COLUMN lease_owner text,
  ADD COLUMN lease_until timestamptz,
  ADD CONSTRAINT provider_operations_lease CHECK ((lease_owner IS NULL) = (lease_until IS NULL));
CREATE UNIQUE INDEX provider_operations_inflight_apply_edge ON provider_operations (edge_key)
  WHERE kind = 'APPLY' AND state IN ('INTENT', 'SENT');

-- +goose Down
DROP INDEX provider_operations_inflight_apply_edge;
ALTER TABLE provider_operations
  DROP CONSTRAINT provider_operations_lease,
  DROP COLUMN lease_until,
  DROP COLUMN lease_owner;
