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

-- name: ActorStatusForShare :one
-- Every API write re-checks its actor under a share lock in the write's own transaction, so an
-- end-all (which updates the row) and an in-flight write by that identity serialize.
SELECT status FROM identities WHERE id = $1 FOR SHARE;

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
  AND (sqlc.narg(actor_id)::uuid IS NULL OR actor_id = sqlc.narg(actor_id))
  AND (sqlc.narg(action)::text IS NULL OR action = sqlc.narg(action))
  AND (sqlc.narg(since)::timestamptz IS NULL OR occurred_at >= sqlc.narg(since))
  AND (sqlc.narg(until)::timestamptz IS NULL OR occurred_at < sqlc.narg(until))
  AND (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before))
ORDER BY id DESC
LIMIT @lim;

-- name: ListProtectedResources :many
-- Admin evidence view (ADR-0012), newest first by evidence row id.
SELECT p.id, p.resource_id, p.key, r.provider, p.source, p.tag_protected, p.admin_selection, p.selected_by,
  p.selection_reason, p.observed_at, p.evidence_digest,
  (p.observed_at <= sqlc.arg(now)::timestamptz - least(p.ttl_seconds, sqlc.arg(ttl_seconds)::integer) * interval '1 second') AS stale
FROM protected_resources p JOIN resources r ON r.id = p.resource_id
WHERE (sqlc.narg(before)::uuid IS NULL OR p.id < sqlc.narg(before))
ORDER BY p.id DESC LIMIT @lim;
