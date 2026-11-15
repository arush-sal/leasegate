-- name: InsertRequest :one
INSERT INTO requests (requester_id, beneficiary_id, source_channel, external_event_id, provider, edge_key,
  entitlement, scope_hash, duration_seconds, reason, emergency, status, required_approvers, decision_id,
  approval_expires_at, extends_grant_id, template_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
RETURNING *;

-- name: GetRequest :one
SELECT * FROM requests WHERE id = $1;

-- name: GetRequestForUpdate :one
SELECT * FROM requests WHERE id = $1 FOR UPDATE;

-- name: UpdateRequestStatus :one
-- Conditional transition: zero rows means the state or version moved.
UPDATE requests SET status = @to_status, version = version + 1, updated_at = now(),
  status_reason = coalesce(sqlc.narg(status_reason), status_reason)
WHERE id = @id AND status = @from_status AND version = @version
RETURNING *;
