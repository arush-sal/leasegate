-- name: ClaimIdempotencyKey :one
-- Returns the existing row on conflict so the caller can replay or reject.
INSERT INTO idempotency_keys (actor_id, idempotency_key, operation_type, request_hash, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (actor_id, idempotency_key, operation_type) DO UPDATE SET actor_id = idempotency_keys.actor_id
RETURNING *, (xmax = 0) AS inserted;

-- name: DeleteExpiredIdempotencyKey :exec
-- Run in the claim transaction so an expired key is claimed afresh.
DELETE FROM idempotency_keys
WHERE actor_id = $1 AND idempotency_key = $2 AND operation_type = $3 AND expires_at <= @now::timestamptz;

-- name: CompleteIdempotencyKey :exec
UPDATE idempotency_keys SET response_status = $2, response_body = $3 WHERE id = $1;

-- name: SweepExpiredIdempotencyKeys :execrows
-- Expired keys never replay (GetIdempotencyKey filters them); this removes them.
DELETE FROM idempotency_keys WHERE expires_at <= @now::timestamptz;
