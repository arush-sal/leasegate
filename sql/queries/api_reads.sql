-- API queries (W1). Despite the file name it also holds the two API-only
-- writes that no F query file covers (InsertApproval, LockIdentity).

-- name: GetIdempotencyKey :one
-- An expired key never replays: the next write with it is fresh.
SELECT * FROM idempotency_keys WHERE actor_id = $1 AND idempotency_key = $2 AND operation_type = $3 AND expires_at > @now::timestamptz;

-- name: GetIdempotencyKeyByID :one
SELECT * FROM idempotency_keys WHERE id = $1;

-- name: ResourceByKey :one
-- Server-side scope derivation (T-31): provider and canonical parents of a key.
SELECT provider, kind, parent_keys FROM resources WHERE key = $1 AND lifecycle = 'active';

-- name: LockIdentity :one
-- Serializes audit appends on an identity's chain (denial audits use the actor as entity).
SELECT id FROM identities WHERE id = $1 FOR UPDATE;

-- name: InsertApproval :one
INSERT INTO approvals (request_id, approver_id, decision, request_version, approved_duration_seconds,
  rejection_reason, decision_id, policy_revision, iam_review_digest, broader_scope_acknowledged)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING *;

-- name: GetApprovalByRequest :one
SELECT * FROM approvals WHERE request_id = $1;

-- name: GetGrantByRequest :one
SELECT * FROM grants WHERE request_id = $1;

-- name: ListRequests :many
-- identity_id NULL lists every request (approver, admin, auditor); before is the id cursor.
SELECT * FROM requests
WHERE (sqlc.narg(identity_id)::uuid IS NULL OR requester_id = sqlc.narg(identity_id) OR beneficiary_id = sqlc.narg(identity_id))
  AND (sqlc.narg(status)::text IS NULL OR status = sqlc.narg(status))
  AND (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before))
ORDER BY id DESC
LIMIT @lim;

-- name: ListGrants :many
SELECT g.* FROM grants g JOIN requests r ON r.id = g.request_id
WHERE (sqlc.narg(identity_id)::uuid IS NULL OR r.requester_id = sqlc.narg(identity_id) OR r.beneficiary_id = sqlc.narg(identity_id))
  AND (sqlc.narg(before)::uuid IS NULL OR g.id < sqlc.narg(before))
ORDER BY g.id DESC
LIMIT @lim;

-- name: ListAuditPage :many
-- Newest first; ids are uuidv7 so id order is insertion order. before is the id cursor.
SELECT * FROM audit_events
WHERE (sqlc.narg(entity_type)::text IS NULL OR entity_type = sqlc.narg(entity_type))
  AND (sqlc.narg(entity_id)::uuid IS NULL OR entity_id = sqlc.narg(entity_id))
  AND (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before))
ORDER BY id DESC
LIMIT @lim;
