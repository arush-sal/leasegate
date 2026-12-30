-- name: CreateAuthRequest :exec
INSERT INTO auth_requests (token_hash, state, nonce, verifier, return_to, expires_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- Single use: the pre-login row is deleted the moment it is read (replay fails).
-- name: ConsumeAuthRequest :one
DELETE FROM auth_requests WHERE token_hash = $1 AND expires_at > @now::timestamptz RETURNING *;

-- name: DeleteExpiredAuthRequests :exec
DELETE FROM auth_requests WHERE expires_at <= $1;

-- name: CreateSession :one
INSERT INTO sessions (token_hash, csrf_hash, identity_id, roles, groups, groups_verified_at,
                      last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, $3, $4, $5, $6, @now::timestamptz, $7, $8)
RETURNING *;

-- Live session joined with its identity; expiry and revocation are checked by the caller's clock.
-- name: GetSessionByTokenHash :one
SELECT s.id, s.csrf_hash, s.identity_id, s.roles, s.groups, s.groups_verified_at,
       s.idle_expires_at, s.absolute_expires_at, s.revoked_at,
       i.issuer, i.subject, i.upstream_subject, i.connector_id, i.email, i.verified_domain, i.status AS identity_status
FROM sessions s JOIN identities i ON i.id = s.identity_id
WHERE s.token_hash = $1;

-- name: TouchSession :exec
UPDATE sessions SET last_seen_at = @now::timestamptz,
  idle_expires_at = LEAST(@idle_expires_at::timestamptz, absolute_expires_at)
WHERE id = @id AND revoked_at IS NULL;

-- name: UpdateSessionRoles :exec
UPDATE sessions SET roles = $2, groups = $3, groups_verified_at = $4 WHERE id = $1 AND revoked_at IS NULL;

-- name: RevokeSession :exec
UPDATE sessions SET revoked_at = COALESCE(revoked_at, @now::timestamptz) WHERE id = @id;

-- name: RevokeIdentitySessions :many
-- rc.6 end-all: revoke every unrevoked session of the identity; returns the revoked ids.
UPDATE sessions SET revoked_at = @now::timestamptz WHERE identity_id = @identity_id AND revoked_at IS NULL
RETURNING id;

-- name: CountLiveSessions :one
SELECT count(*) FROM sessions WHERE identity_id = @identity_id AND revoked_at IS NULL
  AND idle_expires_at > @now::timestamptz AND absolute_expires_at > @now::timestamptz;
