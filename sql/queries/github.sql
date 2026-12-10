-- name: GitHubScopes :many
SELECT * FROM approved_provider_scopes WHERE provider = 'github'
 AND (status = 'approved' OR sqlc.arg(include_pending)::boolean) ORDER BY scope_key;

-- name: ApproveGitHubScope :one
UPDATE approved_provider_scopes SET updated_at = now(), status = 'approved', approved_by = @approved_by, approved_at = @approved_at,
 github_config = @github_config, protect_tag_key = @protect_tag_key, protect_tag_value = @protect_tag_value,
 allowed_catalogs = @allowed_catalogs,
 protected_by_design = @protected_by_design
WHERE provider = 'github' AND scope_key = @scope_key AND status = 'pending' AND external_id = @installation_id
RETURNING *;

-- name: GitHubResources :many
SELECT * FROM resources WHERE provider = 'github' AND lifecycle = 'active' ORDER BY key;

-- name: InsertGitHubLinkState :exec
INSERT INTO github_link_states (state_hash, identity_id, code_verifier, expires_at, created_at)
VALUES (@state_hash, @identity_id, @code_verifier, @expires_at, @created_at);

-- name: ConsumeGitHubLinkState :one
DELETE FROM github_link_states WHERE state_hash = @state_hash AND identity_id = @identity_id AND expires_at > @now
RETURNING code_verifier;

-- name: ListDriftEvents :many
SELECT * FROM drift_events
WHERE (sqlc.narg(provider)::text IS NULL OR provider = sqlc.narg(provider))
 AND (sqlc.narg(review_status)::text IS NULL OR review_status = sqlc.narg(review_status))
 AND (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before))
ORDER BY id DESC LIMIT @lim;

-- name: DriftForUpdate :one
SELECT * FROM drift_events WHERE id = $1 FOR UPDATE;

-- name: ReviewDrift :one
UPDATE drift_events SET review_status = @review_status, resolution = @resolution, reviewer_id = @reviewer_id
WHERE id = @id RETURNING *;

-- name: GitHubInvitationDeadline :one
SELECT i.deadline FROM invites i WHERE i.grant_id = $1 ORDER BY i.created_at DESC LIMIT 1;

-- name: GetDrift :one
SELECT * FROM drift_events WHERE id = $1;

-- name: RefreshGitHubLink :one
-- Re-proving the same account is permitted; a different active principal is never replaced.
UPDATE identity_mappings SET provider_principal_name = @login, proof_at = @proof_at,
 verification_method = 'github_oauth', updated_at = now()
WHERE identity_id = @identity_id AND provider = 'github' AND status = 'active'
 AND provider_principal_id = @principal_id
RETURNING *;
