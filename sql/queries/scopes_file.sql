-- name: ScopeByKeyForUpdate :one
SELECT * FROM approved_provider_scopes WHERE provider = $1 AND scope_key = $2 FOR UPDATE;

-- name: UpdateApprovedScopeFromFile :one
UPDATE approved_provider_scopes SET protect_tag_key = @protect_tag_key, protect_tag_value = @protect_tag_value,
  allowed_catalogs = @allowed_catalogs, eks_config = sqlc.narg(eks_config), github_config = sqlc.narg(github_config), updated_at = now()
WHERE id = @id AND status = 'approved'
RETURNING *;
