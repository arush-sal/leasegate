-- Phase 4 workstream A: GitHub worker queries.

-- name: GitHubOrgScope :one
-- An approved org: its admin config (github.OrgConfig JSON), installation id
-- (external_id) and protect tag, evaluated before every mutation.
SELECT github_config, external_id, protect_tag_key, protect_tag_value FROM approved_provider_scopes
WHERE provider = 'github' AND scope_key = @scope_key AND status = 'approved';

-- name: GitHubScopeStatus :one
-- Any github scope row for the org (discovery of installations).
SELECT status, external_id FROM approved_provider_scopes WHERE provider = 'github' AND scope_key = @scope_key;

-- name: InsertPendingGitHubScope :exec
-- A discovered installation becomes a pending scope for admin approval
-- (GH-002); a pending row follows a reinstall, an approved or revoked one is
-- never changed here.
INSERT INTO approved_provider_scopes (provider, scope_key, external_id, status)
VALUES ('github', @scope_key, @external_id, 'pending')
ON CONFLICT (provider, scope_key) DO UPDATE SET external_id = EXCLUDED.external_id, updated_at = now()
WHERE approved_provider_scopes.status = 'pending' AND approved_provider_scopes.external_id IS DISTINCT FROM EXCLUDED.external_id;

-- name: GitHubPrincipal :one
-- ID-003/GH-012: the beneficiary's github mapping naming the key's user id,
-- the active one first (a revoked one still names whom to revoke from).
SELECT provider_principal_id, status FROM identity_mappings
WHERE identity_id = @identity_id AND provider = 'github' AND provider_principal_id = @principal_id
ORDER BY (status = 'active') DESC, updated_at DESC
LIMIT 1;

-- name: GitHubApplyOperation :one
-- The operation is one of our GitHub APPLY operations on a member edge of
-- the temp team (prefix = github.TempTeamPrefix) whose verified assignment
-- recorded the immutable team id: only that team naming it is ours (Codex
-- P4 H4; a recreated slug with a copied marker has another id).
SELECT EXISTS (SELECT 1 FROM provider_operations o JOIN grants g ON g.id = o.grant_id
  JOIN provider_assignments a ON a.created_by_operation_id = o.id
  WHERE o.id = @id AND o.kind = 'APPLY' AND g.provider = 'github' AND starts_with(o.edge_key, @prefix::text)
    AND a.post_state->>'team_id' = @team_id::text);

-- name: GitHubTempTeamInUse :one
-- Another grant or live assignment depends on the temp team (prefix as above): it is kept.
SELECT EXISTS (SELECT 1 FROM grants g WHERE g.provider = 'github' AND starts_with(g.edge_key, @prefix::text) AND g.id <> @grant_id
                 AND g.state NOT IN ('REVOKED', 'RELEASED', 'CANCELLED', 'BLOCKED')
               UNION ALL
               SELECT 1 FROM provider_assignments a WHERE a.provider = 'github' AND starts_with(a.edge_key, @prefix::text)
                 AND a.state <> 'REMOVED_VERIFIED');

-- name: GitHubEdgeOurs :one
-- A live grant or broker-owned assignment holds the edge (temp team member check).
SELECT EXISTS (SELECT 1 FROM grants g WHERE g.provider = 'github' AND g.edge_key = @edge_key
                 AND g.state NOT IN ('REVOKED', 'RELEASED', 'CANCELLED', 'BLOCKED')
               UNION ALL
               SELECT 1 FROM provider_assignments a WHERE a.provider = 'github' AND a.edge_key = @edge_key AND a.broker_created
                 AND a.state <> 'REMOVED_VERIFIED');

-- name: GitHubOwnedAssignments :many
-- Verified broker-owned edges in an org (prefix = org key || '/'), for drift readback.
SELECT edge_key, post_state_hash, post_state FROM provider_assignments
WHERE provider = 'github' AND broker_created AND state = 'PRESENT_VERIFIED' AND starts_with(edge_key, @prefix::text)
ORDER BY edge_key;
