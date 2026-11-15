-- Phase 3 API queries (workstream B): registered EKS clusters, their
-- allowlists and the scope-compatibility check on an association edge.

-- name: ApprovedEKSScopes :many
SELECT * FROM approved_provider_scopes WHERE provider = 'eks' AND status = 'approved' ORDER BY scope_key LIMIT 500;

-- name: ScopeForUpdate :one
SELECT * FROM approved_provider_scopes WHERE id = $1 FOR UPDATE;

-- name: SetEKSConfig :one
UPDATE approved_provider_scopes SET eks_config = @eks_config, updated_at = now()
WHERE id = @id AND provider = 'eks' AND status = 'approved'
RETURNING *;

-- name: LiveEdgeEntitlements :many
-- Entitlements of every request on edge_key that may still lead to or hold
-- the association: pending, or approved with a grant that is neither blocked
-- nor finished (EKS-003, T-10: one policy ARN per entry, one scope).
SELECT r.id, r.entitlement FROM requests r
LEFT JOIN grants g ON g.request_id = r.id
WHERE r.provider = @provider AND r.edge_key = @edge_key
  AND (r.status = 'PENDING_APPROVAL'
    OR (r.status = 'APPROVED' AND (g.id IS NULL OR g.state NOT IN ('BLOCKED', 'CANCELLED', 'REVOKED', 'RELEASED'))))
ORDER BY r.id;

-- name: GetScope :one
SELECT * FROM approved_provider_scopes WHERE id = $1;
