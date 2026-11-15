-- Phase 3 workstream A: EKS worker queries.

-- name: EKSClusterConfig :one
-- The approved cluster's admin allowlist (eks.ClusterConfig JSON) and its
-- protect tag, evaluated on fresh readbacks before every mutation.
SELECT eks_config, protect_tag_key, protect_tag_value FROM approved_provider_scopes
WHERE provider = 'eks' AND scope_key = @scope_key AND status = 'approved';

-- name: EKSEntryInUse :one
-- Another grant or live assignment depends on an association under the
-- access entry (prefix = entry key || '/assoc/'): the entry is kept.
SELECT EXISTS (SELECT 1 FROM grants g WHERE g.provider = 'eks' AND starts_with(g.edge_key, @prefix::text) AND g.id <> @grant_id
                 AND g.state NOT IN ('REVOKED', 'RELEASED', 'CANCELLED', 'BLOCKED')
               UNION ALL
               SELECT 1 FROM provider_assignments a WHERE a.provider = 'eks' AND starts_with(a.edge_key, @prefix::text)
                 AND a.state <> 'REMOVED_VERIFIED');

-- name: EKSApplyOperation :one
-- The operation is one of our EKS APPLY operations on an association under
-- the entry (prefix as above): an entry tagged with it is broker-created.
SELECT EXISTS (SELECT 1 FROM provider_operations o JOIN grants g ON g.id = o.grant_id
  WHERE o.id = @id AND o.kind = 'APPLY' AND g.provider = 'eks' AND starts_with(o.edge_key, @prefix::text));

-- name: EKSOwnedAssignments :many
-- Verified broker-owned associations on a cluster (prefix = cluster key || '/entry/'), for drift readback.
SELECT edge_key, post_state_hash, post_state FROM provider_assignments
WHERE provider = 'eks' AND broker_created AND state = 'PRESENT_VERIFIED' AND starts_with(edge_key, @prefix::text)
ORDER BY edge_key;
