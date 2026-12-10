-- name: ScopeByKeyForUpdate :one
SELECT * FROM approved_provider_scopes WHERE provider = $1 AND scope_key = $2 FOR UPDATE;

-- name: UpdateApprovedScopeFromFile :one
UPDATE approved_provider_scopes SET protect_tag_key = @protect_tag_key, protect_tag_value = @protect_tag_value,
  allowed_catalogs = @allowed_catalogs, eks_config = sqlc.narg(eks_config), github_config = sqlc.narg(github_config), protected_by_design = @protected_by_design, updated_at = now()
WHERE id = @id AND status = 'approved'
RETURNING *;

-- name: EKSScopeParentProtection :many
-- Approved cluster scopes whose cluster resource (the parent the fresh protect check reads) is tag-protected,
-- and whether the scope has requestable entries (allowed_catalogs, the scope's link to catalog entries, is non-empty).
SELECT s.scope_key, s.protected_by_design, COALESCE(p.tag_protected, false) AS parent_protected,
  (cardinality(s.allowed_catalogs) > 0) AS requestable
FROM approved_provider_scopes s
LEFT JOIN protected_resources p ON p.key = s.scope_key
WHERE s.provider = 'eks' AND s.status = 'approved'
ORDER BY s.scope_key;

-- name: StaleScopeEvidence :execrows
-- A protect-tag change makes every observation discovered under the scope with the old selector stale:
-- observed_at goes back to the epoch so the guard fails closed (EVIDENCE_STALE) until the next discovery.
UPDATE protected_resources p SET observed_at = 'epoch', updated_at = now()
FROM resources r
WHERE r.id = p.resource_id AND r.provider = @provider AND r.metadata->>'scope' = @scope_key::text;
