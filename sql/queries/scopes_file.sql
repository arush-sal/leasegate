-- name: ScopeByKeyForUpdate :one
SELECT * FROM approved_provider_scopes WHERE provider = $1 AND scope_key = $2 FOR UPDATE;

-- name: UpdateApprovedScopeFromFile :one
UPDATE approved_provider_scopes SET protect_tag_key = @protect_tag_key, protect_tag_value = @protect_tag_value,
  allowed_catalogs = @allowed_catalogs, eks_config = sqlc.narg(eks_config), github_config = sqlc.narg(github_config), protected_by_design = @protected_by_design, updated_at = now()
WHERE id = @id AND status = 'approved'
RETURNING *;

-- name: EKSScopeParentProtection :many
-- Approved cluster scopes whose cluster resource (the parent the fresh protect check reads) is tag-protected,
-- and whether the scope has requestable entries (a non-empty, valid allowlist).
SELECT s.scope_key, s.protected_by_design, COALESCE(p.tag_protected, false) AS parent_protected,
  (jsonb_array_length(COALESCE(s.eks_config -> 'allowed_policy_arns', '[]')) > 0
   AND (COALESCE((s.eks_config ->> 'allow_cluster_scope')::boolean, false)
        OR jsonb_array_length(COALESCE(s.eks_config -> 'allowed_namespaces', '[]')) > 0))::boolean AS requestable
FROM approved_provider_scopes s
LEFT JOIN protected_resources p ON p.key = s.scope_key
WHERE s.provider = 'eks' AND s.status = 'approved'
ORDER BY s.scope_key;
