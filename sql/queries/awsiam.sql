-- name: AWSPrincipal :one
-- ID-003: the beneficiary's reviewed mapping to the edge's IAM user key, the
-- active one first (a revoked mapping still names the principal an existing
-- grant must be revoked from).
SELECT provider_principal_id, status FROM identity_mappings
WHERE identity_id = @identity_id AND provider = 'aws' AND provider_principal_name = @principal_key
ORDER BY (status = 'active') DESC, updated_at DESC
LIMIT 1;

-- name: EnsureEdgeResource :exec
-- An IAM edge need not exist to be requested: record its canonical parents
-- (derived from the key) so the guard can classify it. Never touches a
-- non-edge row.
INSERT INTO resources (provider, key, kind, parent_keys) VALUES (@provider, @key, 'edge', @parent_keys)
ON CONFLICT (key) DO UPDATE SET parent_keys = EXCLUDED.parent_keys, lifecycle = 'active'
WHERE resources.kind = 'edge';

-- name: OpenDriftExists :one
SELECT EXISTS (SELECT 1 FROM drift_events WHERE provider = @provider AND edge_key = @edge_key AND kind = @kind
  AND review_status = 'OPEN');
