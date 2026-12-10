-- name: EdgeParents :one
SELECT parent_keys FROM resources WHERE key = $1 AND kind = 'edge' AND lifecycle = 'active';

-- name: ResourceKind :one
SELECT kind FROM resources WHERE key = $1 AND lifecycle = 'active';

-- name: OwnershipEvidence :one
-- Raw discovery-tag and admin-selection evidence for one non-edge resource.
SELECT p.tag_protected, p.admin_selection, p.observed_at, p.evidence_digest, p.ttl_seconds
FROM protected_resources p JOIN resources r ON r.id = p.resource_id
WHERE p.key = $1 AND r.lifecycle = 'active';

-- name: UpsertResource :one
INSERT INTO resources (provider, key, kind, parent_keys, provider_ids, metadata)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (key) DO UPDATE SET
  parent_keys = EXCLUDED.parent_keys, provider_ids = EXCLUDED.provider_ids, metadata = EXCLUDED.metadata,
  lifecycle = 'active', last_seen_at = now()
RETURNING *;

-- name: UpsertTagObservation :one
-- Discovery writes the tag observation only; it never touches admin_selection.
INSERT INTO protected_resources (resource_id, key, source, tag_protected, tag_evidence, observed_at, evidence_digest)
VALUES (@resource_id, @key, CASE WHEN @tag_protected::boolean THEN 'DISCOVERY_TAG' ELSE 'ADMIN_SELECTION' END,
  @tag_protected, @tag_evidence, @observed_at, @evidence_digest)
ON CONFLICT (key) DO UPDATE SET
  tag_protected = EXCLUDED.tag_protected, tag_evidence = EXCLUDED.tag_evidence, observed_at = EXCLUDED.observed_at,
  evidence_digest = EXCLUDED.evidence_digest, source = EXCLUDED.source, updated_at = now()
RETURNING *;

-- name: SetAdminSelection :one
UPDATE protected_resources SET admin_selection = @selection, selected_by = @selected_by,
  selection_reason = @selection_reason, selected_at = @selected_at, updated_at = now()
WHERE key = @key
RETURNING *;

-- name: ProtectedStateForUpdate :one
-- Row-locked selection state of one active non-edge resource (declarative scopes file root_selection).
SELECT p.resource_id, p.admin_selection, p.selection_reason, p.evidence_digest, p.tag_protected, p.selected_by
FROM protected_resources p JOIN resources r ON r.id = p.resource_id
WHERE p.key = $1 AND r.lifecycle = 'active'
FOR UPDATE OF p;

-- name: SelectionConflictAudited :one
-- Whether the scopes-file selection conflict for this resource and file sha (the audit reason) is already recorded.
SELECT EXISTS (SELECT 1 FROM audit_events WHERE entity_type = 'resource' AND entity_id = $1
  AND action = 'resource.selection_conflict' AND reason = $2);

-- name: SelectionConflictRoots :many
-- Roots where an admin EXCLUDED selection blocks the scopes file's manageable (doctor WARN).
SELECT DISTINCT p.key FROM protected_resources p
JOIN identities i ON i.id = p.selected_by
JOIN audit_events a ON a.entity_type = 'resource' AND a.entity_id = p.resource_id AND a.action = 'resource.selection_conflict'
WHERE p.admin_selection = 'EXCLUDED' AND NOT (i.issuer = 'leasegate:system' AND i.subject = 'scopes-file')
ORDER BY p.key;
