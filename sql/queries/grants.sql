-- name: InsertGrant :one
INSERT INTO grants (request_id, provider, edge_key, entitlement, approved_duration_seconds, emergency, approved_diff_hash)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: GetGrant :one
SELECT * FROM grants WHERE id = $1;

-- name: GetGrantForUpdate :one
SELECT * FROM grants WHERE id = $1 FOR UPDATE;

-- name: UpdateGrantState :one
-- Conditional transition: zero rows means the state or version moved.
-- activated_at also sets expires_at = activated_at + approved duration (CHECKed).
UPDATE grants SET
  state = @to_state,
  version = version + 1,
  updated_at = now(),
  reason_code = coalesce(sqlc.narg(reason_code), reason_code),
  activated_at = coalesce(sqlc.narg(activated_at), activated_at),
  expires_at = coalesce(sqlc.narg(activated_at)::timestamptz + make_interval(secs => approved_duration_seconds), expires_at),
  revoke_verified_at = coalesce(sqlc.narg(revoke_verified_at), revoke_verified_at),
  overdue_at = coalesce(sqlc.narg(overdue_at), overdue_at),
  early_revoked_at = coalesce(sqlc.narg(early_revoked_at), early_revoked_at),
  early_revoked_by = coalesce(sqlc.narg(early_revoked_by), early_revoked_by),
  early_revoke_reason = coalesce(sqlc.narg(early_revoke_reason), early_revoke_reason)
WHERE id = @id AND state = @from_state AND version = @version
RETURNING *;

-- name: SetGrantResidual :exec
-- The IAM review's residual bound, recorded before activation (frozen afterwards by grants_residual_frozen).
UPDATE grants SET residual_kind = @residual_kind, residual_max_seconds = @residual_max_seconds
WHERE id = @id AND activated_at IS NULL;
