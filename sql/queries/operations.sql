-- name: InsertOperation :one
INSERT INTO provider_operations (grant_id, assignment_id, kind, edge_key, expected_pre_hash, expected_post, approved_diff_hash, river_job_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: GetOperation :one
SELECT * FROM provider_operations WHERE id = $1;

-- name: UpdateOperationState :one
UPDATE provider_operations SET state = @to_state, attempts = attempts + 1, updated_at = now(),
  provider_request_id = coalesce(sqlc.narg(provider_request_id), provider_request_id),
  last_error = sqlc.narg(last_error)
WHERE id = @id AND state = @from_state
RETURNING *;

-- name: RecordOperationOutcome :one
-- The APPLY's provider call returned success (or operation-bound creation
-- evidence): the only proof its edge may be recorded as broker-created.
UPDATE provider_operations SET outcome = @outcome, updated_at = now(),
  provider_request_id = coalesce(sqlc.narg(provider_request_id), provider_request_id)
WHERE id = @id AND kind = 'APPLY' AND state = 'SENT' AND outcome IS NULL
RETURNING *;
