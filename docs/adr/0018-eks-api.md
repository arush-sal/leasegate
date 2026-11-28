# ADR-0018: EKS cluster registration, allowlist and request API

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 3 workstream B; owner to accept)
- Requirements: EKS-001, EKS-002 (API side), EKS-003 (overlap), ID-003, TF-001, OPA-001..003
- Evidence: `internal/api/eks.go`, `internal/api/eks_integration_test.go`, `internal/policy/{authorize,eks_test}.go`,
  `policies/leasegate/{lib,configuration}`, `policies/data/limits.json`, `schemas/policy-input.json`, `sql/queries/eks.sql`

## Context

Phase 3 adds EKS access policy associations on access entries (spec 9.3, 4.5). A cluster has at most one
access entry per IAM principal and one association per policy ARN, with one scope. The API never calls EKS:
it decides from the registry (`approved_provider_scopes`), discovery rows written by the worker
(`resources`), identity mappings and live requests. The worker re-checks everything before any write (ADR-0017).

## Decision

1. **Registration.** `POST /admin/scopes` accepts provider `eks` with `scope_key` = cluster key
   `aws/<acct>/eks/<region>/<cluster>` and a required `eks` allowlist (`eks.ClusterConfig.Validate`). The
   cluster's account must already be an approved aws scope (else 403 OUT_OF_SCOPE). Configuration action
   `config.scope_register`, target = the cluster key. `eks` on an aws scope is a 400.
2. **Allowlist replacement.** `POST /admin/scopes/{id}/eks-allowlist` replaces the allowlist of an approved
   eks scope: configuration action `config.eks_allowlist` (setting `allowlist`), audited as
   `scope.eks_allowlist_updated` with before/after digests. Non-eks scope 400, unknown 404.
3. **Cluster listing.** `GET /eks/clusters` lists approved eks scopes with the allowlist, the discovered
   `authentication_mode` (null until discovered), `access_entries_supported`, and `request_entry_key` for the
   caller (admin: `beneficiary_id`) from the active aws mapping's discovered user ARN (null without one).
4. **Request hard checks before policy, nothing stored on refusal.** Key parses as an association for an IAM
   user (400; roles, node, Fargate and system principals are outside the grammar); entitlement is the
   association kind with a canonical scope (400); cluster registered (403 OUT_OF_SCOPE); discovered with API or
   API_AND_CONFIG_MAP (403 OUT_OF_SCOPE; CONFIG_MAP-only is blocked); policy ARN and scope allowlisted (403
   OUT_OF_SCOPE); principal key and discovered ARN + unique ID equal the beneficiary's active mapping (403
   NOT_AUTHORIZED, ID-003); a discovered entry that is not STANDARD (403 OUT_OF_SCOPE, EKS-002). Parents are
   `[cluster, IAM user]` (guard: tag-protected or non-MANAGEABLE parent => PROTECTED_TERRAFORM /
   OWNERSHIP_UNKNOWN). Approval re-runs these checks.
5. **Overlap (spec 4.5, T-10).** A discovered association on the same edge with a different scope, or any
   live request on the edge (pending, or approved with a grant not BLOCKED/CANCELLED/REVOKED/RELEASED) with a
   different scope, is 409 `SCOPE_CONFLICT` (new API error code). The exact same scope is allowed: the
   worker shares a broker-owned association or reports ALREADY_HAS_ACCESS for a preexisting one. Nothing is
   ever widened. The check is not serialized; a concurrent race is caught by the worker (SCOPE_CONFLICT block).
6. **Review.** `GET /requests/{id}` carries `eks_review` (cluster, principal, policy ARN, scope, entry
   present/type/broker-created) with warnings `NAMESPACE_UNVERIFIED` (any namespace scope: EKS does not verify
   namespaces and LeaseGate never creates them), `PREEXISTING_ENTRY` (preserved, never deleted),
   `EXISTING_ASSOCIATION` and `ACCESS_MODE_UNSUPPORTED`. No acknowledgment digest: eks approvals take none.
7. **Policy, input schema 4.** `entitlement.eks.namespaces` is added (schema 4). Rego allows eks only for
   kind `eks_access_policy_association` with cluster scope (no namespaces) or namespace scope (1..25),
   `max_duration_seconds.eks` 12 h, and denies policies in `limits.eks.cluster_scope_admin_only_policies`
   (AmazonEKSClusterAdminPolicy) at cluster scope unless the actor is an admin. Go `eksCheck` independently
   requires `eks.ScopeOf` to succeed on request, approval and provision (`ErrEKSEntitlement`, 400). Emergency
   EKS grants are not allowed (the emergency entrypoint only allows GitHub permissions).

## Consequences

- The UI builds `edge_key = request_entry_key + "/assoc/" + policy ARN` and never composes principals.
- An allowlist change does not touch existing grants; the worker re-checks `eks_config` before writes.
- `SCOPE_CONFLICT` is an API-local code (like `INTERNAL_ERROR`), not in `domain.ErrorCodes`.
