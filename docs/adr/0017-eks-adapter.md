# ADR-0017: Amazon EKS access entry adapter

- Status: Proposed (Phase 3 workstream A; owner to accept)
- Requirements: EKS-001..003, CORE-005, ID-003, SEC-003, TF-001/GATE-001, T-09..T-12, T-25, T-26;
  GATE-003 PENDING-SANDBOX
- Evidence: `internal/providers/eks` (`keys.go`, `provider.go`, `ekfake`), `internal/jobs/eks.go`,
  `internal/jobs/eks_integration_test.go`, `sql/queries/eks_worker.sql`

## Context

Phase 3 adds native EKS access entries (spec 4.5, 9.3). No AWS account, cluster or credentials exist: every
test runs against the in-memory `ekfake` and PostgreSQL. The spec's sandbox exit gate stays PENDING-SANDBOX.
EKS `AssociateAccessPolicy` is an upsert (matrix K6b/F-1), an access entry may or may not exist before a grant,
and deleting an entry cascades to all of its associations (K8).

## Decision

1. **Narrow client.** `eks.API` lists only DescribeCluster, List/DescribeAccessEntry,
   ListAssociatedAccessPolicies, Create/DeleteAccessEntry and Associate/DisassociateAccessPolicy; `*eks.Client`
   satisfies it. There is no `Update*`, cluster, node group, Fargate or Kubernetes call, so RBAC, `aws-auth`,
   entry groups/username and the authentication mode are unreachable (EKS-002; `TestAPIHasNoUpdate`). One
   `eks.Provider` serves one account across the configured regions (`LEASEGATE_PROVIDERS_EKS_{ENABLED,
   ACCOUNT_ID,REGIONS,ENDPOINT}`; credentials only from the SDK default chain; the endpoint is dev/loopback only).
2. **Eligibility.** Only `API` / `API_AND_CONFIG_MAP` clusters (K1); any other mode makes every call a
   permanent refusal (EXTERNAL_PREREQUISITE). Only IAM user principals parse as keys (roles, node, Fargate,
   system principals are never requestable); a non-STANDARD entry is a permanent refusal. The principal is the
   beneficiary's active Phase 2 mapping for the key's IAM user (ID-003), re-checked before every write.
3. **Parents and the entry.** An association's canonical parents are the cluster and the IAM user. The entry
   is not a parent (the broker may create it); the worker checks a present entry before every write
   (`docs/terraform-ownership.md`): one the broker created (owner tag naming one of our EKS APPLY operations)
   must not be protect-tagged or EXCLUDED; any other must be discovered, MANAGEABLE, untagged and fresh.
4. **Apply.** No entry: create a STANDARD entry, no groups or username, tagged `leasegate:owner` +
   `leasegate:operation-id` (creation evidence, SEC-003), `ClientRequestToken` = operation ID. A present
   entry is used as is and never modified. A present association, any scope, is never written
   (NOOP_ALREADY_PRESENT; with a different scope the worker blocks SCOPE_CONFLICT, with the same scope it is
   ALREADY_HAS_ACCESS or a share of our own verified association). The association response with
   `associatedAt != modifiedAt` means the upsert hit an association that appeared after our readback: reported
   NOOP_ALREADY_PRESENT, so the worker records it OBSERVED, opens an AMBIGUOUS_OWNERSHIP drift event and never
   owns it. A permanent association failure deletes the entry this call created.
5. **Readback.** ACTIVE only when readback shows the exact policy ARN with exactly the approved scope; REVOKED
   only when the ARN is absent; a lagging or failing read is never success (the worker snoozes, then
   VERIFY_TIMEOUT). The observed hash binds principal, policy and scope only.
6. **Revoke and cleanup.** Disassociate only when the live scope equals the recorded one (else held
   ambiguous; an open drift event also makes the guard refuse). After REVOKED, and never gating it, the worker
   deletes the entry only when its operation tag names one of our EKS APPLY operations, no other non-terminal
   grant or live assignment has an association under it (refcount), cluster/principal evidence is fresh and
   the entry unprotected, and the live entry has zero associations; readback must show it gone. A kept entry
   grants no access policy and is reported `EKS_ENTRY_RETAINED`. Deletions are audited on the grant chain.
7. **Drift.** Reconcile reports `EKS_ACCESS_MODE_UNSUPPORTED` and retained broker entries; the worker reads
   back every verified owned association and reports `EKS_ASSOCIATION_CHANGED` / `EKS_ASSOCIATION_LOST`. Nothing
   is restored or removed.

## Consequences

- Residual race (ponytail): another grant associating to a broker entry between the cleanup's association list
  and its delete would lose that association; grants under one entry are refcounted first, and
  VerifyApply/Reconcile catch the rest.
- EKS stores the IAM user's unique ID; a recreated user with the same ARN is not detectable through the EKS API.
  The worker's mapping check (unique ID from IAM) is the guard; the adapter only requires a mapped principal.
- `associatedAt`/`modifiedAt` upsert semantics, eventual-consistency timings and error codes on the real API are
  UNVERIFIED until the sandbox run (GATE-003).
