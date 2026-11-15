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

-- name: PendingPastDeadline :many
-- FLOW-002 approval sweep: PENDING_APPROVAL requests whose deadline passed.
SELECT * FROM requests
WHERE status = 'PENDING_APPROVAL' AND approval_expires_at <= @now::timestamptz
ORDER BY approval_expires_at LIMIT @lim;

-- name: PendingDueReminder :many
-- FLOW-002: PENDING_APPROVAL requests not reminded within @every.
SELECT * FROM requests
WHERE status = 'PENDING_APPROVAL' AND (approval_expires_at IS NULL OR approval_expires_at > @now::timestamptz)
  AND coalesce(reminded_at, created_at) + make_interval(secs => @every_seconds::float8) <= @now::timestamptz
ORDER BY created_at LIMIT @lim;

-- name: MarkReminded :execrows
-- Conditional: zero rows means another sweep reminded it or it moved on.
UPDATE requests SET reminded_at = @now::timestamptz
WHERE id = @id AND status = 'PENDING_APPROVAL' AND version = @version
  AND coalesce(reminded_at, created_at) + make_interval(secs => @every_seconds::float8) <= @now::timestamptz;

-- name: CountRecentEmergency :one
-- FLOW-004: emergency requests for a beneficiary since @since (daily cap).
SELECT count(*)::int FROM requests WHERE beneficiary_id = @beneficiary_id AND emergency AND created_at > @since::timestamptz;
