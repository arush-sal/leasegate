-- name: UpsertIdentity :one
INSERT INTO identities (issuer, subject, upstream_subject, connector_id, email, verified_domain)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (issuer, subject) DO UPDATE SET
  email = EXCLUDED.email,
  email_history = CASE WHEN identities.email = EXCLUDED.email THEN identities.email_history
                       ELSE identities.email_history || to_jsonb(identities.email) END,
  upstream_subject = EXCLUDED.upstream_subject,
  connector_id = EXCLUDED.connector_id,
  verified_domain = EXCLUDED.verified_domain,
  updated_at = now()
RETURNING *;

-- name: GetIdentity :one
SELECT * FROM identities WHERE id = $1;

-- name: IdentityEmailsByIDs :many
SELECT id, email FROM identities WHERE id = ANY($1::uuid[]);

-- name: GetIdentityForUpdate :one
-- Row-locked identity (end-all and enable serialize on it, and on its audit chain).
SELECT * FROM identities WHERE id = $1 FOR UPDATE;

-- name: DisableIdentity :one
-- rc.6 end-all. Idempotent: an identity already disabled keeps its original disable record.
UPDATE identities SET status = 'disabled', updated_at = now(),
  disabled_at = CASE WHEN status = 'disabled' AND disabled_at IS NOT NULL THEN disabled_at ELSE @now::timestamptz END,
  disabled_by = CASE WHEN status = 'disabled' AND disabled_at IS NOT NULL THEN disabled_by ELSE @disabled_by::uuid END,
  disabled_reason = CASE WHEN status = 'disabled' AND disabled_at IS NOT NULL THEN disabled_reason ELSE @reason::text END
WHERE id = @id
RETURNING *;

-- name: EnableIdentity :one
UPDATE identities SET status = 'active', updated_at = now(), disabled_at = NULL, disabled_by = NULL, disabled_reason = NULL
WHERE id = $1
RETURNING *;

-- name: IdentityPendingRequests :many
-- PENDING_APPROVAL requests the identity made or would benefit from (end-all cancels them).
SELECT * FROM requests WHERE status = 'PENDING_APPROVAL' AND (requester_id = @identity_id OR beneficiary_id = @identity_id)
ORDER BY id;

-- name: IdentityOpenGrants :many
-- Every non-terminal grant the identity is the beneficiary of (its own access).
SELECT g.* FROM grants g JOIN requests r ON r.id = g.request_id
WHERE r.beneficiary_id = @identity_id AND g.state NOT IN ('REVOKED', 'RELEASED', 'CANCELLED')
ORDER BY g.id;

-- name: ActiveIdentityIDs :many
-- The subset of ids whose identity is active (notifications skip disabled identities).
SELECT id FROM identities WHERE id = ANY(@ids::uuid[]) AND status = 'active' ORDER BY id;
