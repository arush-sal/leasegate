-- name: GuardEdge :one
-- The live assignment for an edge plus whether an OPEN drift event exists for it.
SELECT a.broker_created, a.removable, a.state,
  EXISTS (SELECT 1 FROM drift_events d WHERE d.edge_key = a.edge_key AND d.review_status = 'OPEN') AS open_drift
FROM provider_assignments a
WHERE a.edge_key = $1 AND a.state <> 'REMOVED_VERIFIED';

-- name: InsertAssignment :one
INSERT INTO provider_assignments (provider, edge_key, broker_created, state, removable, original_snapshot,
  original_snapshot_hash, post_state, post_state_hash, provider_ids, created_by_operation_id, owned_since, verified_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
RETURNING *;

-- name: GetAssignmentForUpdate :one
SELECT * FROM provider_assignments WHERE provider = $1 AND edge_key = $2 AND state <> 'REMOVED_VERIFIED' FOR UPDATE;

-- name: InsertAssignmentRef :one
INSERT INTO grant_assignment_refs (grant_id, assignment_id) VALUES ($1, $2) RETURNING *;
