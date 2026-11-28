# ADR-0016: Configuration policy entrypoint and the IAM request API

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 2 workstream B; owner to accept)
- Requirements: IAM-002, IAM-003, IAM-005, IAM-006, ID-003, OPA-001..003, TF-001 (admin selection), T-07, T-08
- Evidence: `internal/api/{iam,admin,catalog}.go`, `internal/api/iam_integration_test.go`,
  `internal/policy/{authorize,iam_test}.go`, `policies/leasegate/configuration`, `internal/guard/derived.go`

## Context

Phase 2 adds AWS IAM grants, whose targets (user-policy attachments, group memberships, broker-owned custom
policies, role-assume eligibility) usually do not exist before they are requested, and whose blast radius
depends on policy documents the approver must see. Phase 1 left admin resource selection, scope registration
and identity mapping without an API, and the approver group fixed in the bundle.

## Decision

1. **Configuration entrypoint.** `data.leasegate.configuration.decision` decides `config.scope_register`,
   `config.resource_select`, `config.identity_map` and `config.identity_unmap`. Go independently requires a
   fresh admin role and a non-blank reason (`Authorizer.AuthorizeConfiguration`). Each write is idempotent,
   CSRF-protected, and commits the change, the decision record and an audit event (entity `scope`,
   `resource` or `identity_mapping`) in one transaction; denials are recorded on the actor's chain. No
   configuration write touches a provider or a provider tag.
2. **Selection binds evidence.** `POST /admin/resources/{id}/selection` must echo the `evidence_digest` the
   admin reviewed (409 otherwise). Only resources are selectable; an edge inherits the worst parent class. A
   tag-protected resource stays protected whatever is selected (ADR-0012).
3. **Identity mapping (ID-003).** Only an IAM user discovered in an approved account can be mapped; the
   principal ID is the discovered unique ID. An identity or principal that already has an active mapping is
   ambiguous (409, from the partial unique indexes). Requests and approvals need the beneficiary's active
   mapping to be the edge's user with the same unique ID; a recreated same-name user does not match.
4. **IAM hard checks before policy, nothing stored on refusal.** Edge parses (400), is requestable (else 403
   `OUT_OF_SCOPE`: group/role policy attachments, matrix I6), account is an approved scope (else 403
   `OUT_OF_SCOPE`), entitlement is the edge's kind/permission (400), a custom document parses and hashes to
   the edge (400), the role trust verdict is not `OUT_OF_SCOPE` (403), and the mapping matches (403
   `NOT_AUTHORIZED`).
5. **Derived parents.** An absent IAM edge gets its canonical parents from the key grammar both in the API
   (`scopeKeys`) and in the guard (`guard.DerivedParents`), so every parent (user, policy/group/role,
   account) must be eligible; a stored edge row always wins.
6. **Review binding (IAM-003).** The API builds the review with `awsiam.BuildReview` from discovery
   metadata at request and approval time, and hands it to policy as `input.iam` (input schema 3). Rego
   denies a review with a full `*` service, privilege escalation for a non-admin requester, and an
   approval/provision whose review requires acknowledgment without it. Approving a review that requires
   acknowledgment needs `acknowledged_review_digest` equal to the current digest (else 409
   `BROADER_SCOPE_REQUIRES_ACK`); any supplied digest must be current. The approval stores the digest and the
   acknowledgment; the worker re-derives the review and blocks on a different digest (workstream A).
7. **Residual disclosure (IAM-005).** `GET /grants/{id}` for aws shows the review's residual, or the 12 h STS
   worst case when the review cannot be rebuilt, with `until = revoke_verified_at + max_seconds`.
8. **Reads.** `GET /resources` shows read-time eligibility; non-admins see only eligible aws groups,
   policies and roles with the request edge for their mapped user. `GET /catalog` serves the reviewed
   `policies/data/catalog.json` (validated at startup). `GET /iam/policy-analysis` is pure computation; the
   API never calls AWS, so the advisory simulator always reports `SIMULATOR_UNAVAILABLE`.

## Consequences

- Policy input schema 2 -> 3 (`iam`, `config.*` actions); every fixture and the bundle digest change.
- Emergency grants stay unavailable for aws (the emergency policy allows GitHub permissions only), so every
  IAM grant has an approval row carrying the review digest.
- Not built: `PolicyAnalysis.matches` (existing-policy reuse search), residual on list views, four-eyes for
  admin mappings (an admin can map any identity, including their own; it is audited).
