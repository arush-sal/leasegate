-- Phase 2 API queries (workstream B): provider scopes, resource reads and
-- selection, identity mappings and identity listing.

-- name: ApprovedScope :one
SELECT * FROM approved_provider_scopes WHERE provider = $1 AND scope_key = $2 AND status = 'approved';

-- name: ListScopes :many
SELECT * FROM approved_provider_scopes ORDER BY id DESC LIMIT 200;

-- name: InsertApprovedScope :one
-- Zero rows: the (provider, scope_key) is already registered.
INSERT INTO approved_provider_scopes (provider, scope_key, status, approved_by, approved_at, allowed_catalogs,
  protect_tag_key, protect_tag_value, eks_config, protected_by_design)
VALUES (@provider, @scope_key, 'approved', @approved_by, @approved_at, @allowed_catalogs, @protect_tag_key, @protect_tag_value,
  sqlc.narg(eks_config), @protected_by_design)
ON CONFLICT (provider, scope_key) DO NOTHING
RETURNING *;

-- name: GetResource :one
SELECT * FROM resources WHERE id = $1 AND lifecycle = 'active';

-- name: ResourceRow :one
SELECT * FROM resources WHERE key = $1 AND lifecycle = 'active';

-- name: EdgesWithPrefix :many
-- Observed edges under a key prefix (an IAM group's attached policies).
SELECT * FROM resources WHERE lifecycle = 'active' AND kind = 'edge' AND starts_with(key, @prefix::text) ORDER BY key;

-- name: ProtectedResourceForUpdate :one
SELECT * FROM protected_resources WHERE resource_id = $1 FOR UPDATE;

-- name: ListResources :many
-- Eligibility rank at read time, as GuardStore classifies (ADR-0012): 3 PROTECTED (tag wins), 0 ELIGIBLE
-- (MANAGEABLE, observed within min(row ttl, guard ttl)), 1 STALE (MANAGEABLE, older), 2 UNKNOWN. An edge takes
-- the worst over its parents. before is the id cursor.
WITH cls AS (
  SELECT p.key, CASE
    WHEN p.tag_protected THEN 3
    WHEN p.admin_selection = 'MANAGEABLE' AND p.observed_at <= sqlc.arg(now)::timestamptz
      AND p.observed_at > sqlc.arg(now)::timestamptz - least(p.ttl_seconds, sqlc.arg(ttl_seconds)::integer) * interval '1 second' THEN 0
    WHEN p.admin_selection = 'MANAGEABLE' THEN 1
    ELSE 2 END AS rank
  FROM protected_resources p
), ranked AS (
  SELECT r.id, r.provider, r.key, r.kind, r.parent_keys, r.metadata, (CASE
    WHEN r.kind = 'resource' THEN coalesce((SELECT c.rank FROM cls c WHERE c.key = r.key), 2)
    ELSE (SELECT coalesce(max(coalesce(c.rank, 2)), 2) FROM unnest(r.parent_keys) AS pk(key) LEFT JOIN cls c ON c.key = pk.key)
    END)::integer AS rank
  FROM resources r
  WHERE r.lifecycle = 'active' AND r.provider = sqlc.arg(provider)
    AND (sqlc.narg(kind)::text IS NULL OR r.kind = sqlc.narg(kind))
    AND (sqlc.narg(key_regex)::text IS NULL OR r.key ~ sqlc.narg(key_regex))
    AND (sqlc.narg(before)::uuid IS NULL OR r.id < sqlc.narg(before))
)
SELECT k.id, k.provider, k.key, k.kind, k.parent_keys, k.metadata, k.rank,
  p.tag_protected, p.admin_selection, p.selection_reason, p.selected_by, p.selected_at, p.observed_at, p.evidence_digest
FROM ranked k LEFT JOIN protected_resources p ON p.key = k.key
WHERE (sqlc.narg(rank)::integer IS NULL OR k.rank = sqlc.narg(rank))
ORDER BY k.id DESC
LIMIT sqlc.arg(lim);

-- name: ActiveMapping :one
SELECT * FROM identity_mappings WHERE identity_id = $1 AND provider = $2 AND status = 'active';

-- name: MappingsForIdentity :many
SELECT * FROM identity_mappings WHERE identity_id = $1 AND status <> 'revoked' ORDER BY id;

-- name: GetMapping :one
SELECT * FROM identity_mappings WHERE id = $1;

-- name: ListMappings :many
SELECT * FROM identity_mappings
WHERE (sqlc.narg(provider)::text IS NULL OR provider = sqlc.narg(provider))
  AND (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before))
ORDER BY id DESC
LIMIT sqlc.arg(lim);

-- name: InsertActiveMapping :one
-- Zero rows: the identity or the principal already has an active mapping (ambiguous, ID-003).
INSERT INTO identity_mappings (identity_id, provider, provider_principal_id, provider_principal_name, verification_method,
  reviewer_id, proof_at, status)
VALUES (@identity_id, @provider, @principal_id, @principal_name, @verification_method, @reviewer_id, @proof_at, 'active')
ON CONFLICT DO NOTHING
RETURNING *;

-- name: RevokeMapping :one
UPDATE identity_mappings SET status = 'revoked', updated_at = now() WHERE id = $1 AND status = 'active' RETURNING *;

-- name: ListIdentities :many
SELECT * FROM identities
WHERE (sqlc.narg(email)::text IS NULL OR starts_with(lower(email), lower(sqlc.narg(email))))
  AND (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before))
ORDER BY id DESC
LIMIT sqlc.arg(lim);
