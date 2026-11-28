# ADR-0015: AWS IAM adapter, broker-owned policies and review binding

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 2 workstream A; owner to accept)
- Requirements: IAM-001..006, ID-003, SEC-003, CORE-005, T-04..T-08, T-26, T-30
- Evidence: `internal/providers/awsiam`, `internal/iampolicy`, `internal/jobs/awsiam.go`,
  `internal/jobs/awsiam_integration_test.go`, `scripts/test-aws-local.sh`

## Context

Phase 2 adds the first real provider. No AWS account or credentials exist; every test runs against an
in-memory fake (`awsiam/iamfake`) or, optionally, LocalStack on 127.0.0.1. The exit gate (spec 15) needs an
owner-provided sandbox account and written mutation authorization and stays PENDING.

## Decision

1. **Narrow client.** The adapter takes an `awsiam.API` interface listing only the IAM calls it uses;
   `*iam.Client` satisfies it unchanged. It has no trust-policy, credential, inline-policy, user/role
   creation or group/role attachment write (matrix I6, I8, I12, I13 stay unreachable by construction).
   Credentials come only from the SDK default chain at runtime (`LEASEGATE_PROVIDERS_AWS_*` holds account,
   region and an optional dev-only loopback endpoint, never secrets).
2. **Edges.** Requestable: user managed-policy attachment, group membership, broker-owned custom policy,
   role assumption (broker-owned `sts:AssumeRole` policy on exactly the role ARN). Group/role policy
   attachments are discovered for review only. Apply writes only onto an absent edge; an existing edge is
   `NOOP_ALREADY_PRESENT`, so preexisting access is never owned or removed (T-04).
3. **Principal.** Every call re-reads the user and requires its unique ID to equal the reviewed mapping
   (`identity_mappings.provider_principal_id`). A recreated same-name user is a different principal:
   writes fail permanently, readback shows our edge absent, revoke touches nothing.
4. **Broker-owned policies** live under `/leasegate/` with name
   `leasegate-<16 hex content hash>-<8 hex unique-ID hash>` (content: document hash; for role assumption the
   role key hash, so the policy is found if the role is deleted) and tags `leasegate:owner=leasegate` and
   `leasegate:operation-id=<APPLY op>`. The operation tag proves who created the *policy*, never who
   attached it, so it is not reported as `CreatedByOperation` (Codex P2 H2): a retry of the same operation
   before the attach reuses its own unattached policy; a crash after the attach (before the recorded
   outcome) holds `AMBIGUOUS_OWNERSHIP`; a policy tagged by another operation is never adopted (permanent
   error). The broker policy is not a canonical parent of its edge (its ARN depends on the principal), so
   the worker checks it separately before revoke: once discovered with the protect tag or an admin
   `EXCLUDED` selection it is never detached or deleted (`REVOKE_GUARD_DENIED` hold, Codex P2 H1). Revoke detaches, deletes non-default versions, deletes
   the policy if nothing else is attached; a failed cleanup leaves an unattached (powerless) policy that
   Reconcile reports as `BROKER_POLICY_ORPHAN`.
5. **Trust is read, never edited.** Role assumption requires `DELEGATES_TO_ACCOUNT`; `NAMES_PRINCIPAL` is
   existing access (observed, `ALREADY_HAS_ACCESS`); `REJECTS`, `UNVERIFIED` and `OUT_OF_SCOPE` block
   (`EXTERNAL_PREREQUISITE`, T-06).
6. **Review binding.** `awsiam.BuildReview` is the only review builder: the API feeds it discovery
   metadata, the worker feeds it live readback (`Provider.Review`) at preflight. Equal evidence gives an
   equal digest. Preflight, and again every APPLY write including retries (Codex P2 H3), blocks
   `SCOPE_CONFLICT` unless the approval stores exactly that digest and, when the review requires it, the
   approver's acknowledgment. Every APPLY write also requires the beneficiary's mapping to be active and
   to name the principal recorded on the operation (`EXTERNAL_PREREQUISITE` otherwise, Codex P2 H4); a
   revoked mapping is only used to revoke. The live review is handed to provision policy
   (`jobs.Provision.IAM`).
7. **Static analysis is advisory** (`internal/iampolicy`, no SDK): anything undecidable is
   `UNVERIFIED_SCOPE` or another acknowledgment-requiring warning; broader-than-requested uses a sound (not
   complete) glob containment test. The simulator hook (`SimulateCustomPolicy`) never clears a warning.
8. **Residual exposure** (IAM-005, T-08): role grants report `STS_SESSION` up to the role's
   `MaxSessionDuration` (12 h when unknown); policies allowing `sts:AssumeRole`, or any Allow `NotAction`
   statement (eligibility uncertain), report 12 h; other user-direct grants report `PROPAGATION` with
   residual beyond propagation UNVERIFIED. The API discloses this for a grant never activated; once a grant
   was active it discloses the 12 h STS maximum, because historical bounds are not persisted and the live
   review may have narrowed since (Codex P2 M1; list and detail responses, M3). Sessions are never
   invalidated.
9. **No adapter-side retries.** Eventual consistency is handled by the worker's readback loop
   (`VerifyTimeout`); errors with transient AWS codes, server faults or no API code are retried, every
   other API error is permanent.

## Consequences

- Attachments and memberships carry no creation evidence: a crash between the write and the recorded
  outcome holds `AMBIGUOUS_OWNERSHIP` (ADR-0014 semantics, accepted).
- Only customer managed and attached AWS managed policies are discovered; an unattached AWS managed policy
  cannot be requested until it is discovered (ponytail ceiling in `discoverPolicies`).
- Emergency aws grants have no approval digest and block `SCOPE_CONFLICT` until an emergency review path
  exists.
- Deferred: broker-created temporary roles (I10), multi-account mapping, non-commercial partitions,
  access-lost notifications for owned edges that disappear (revocation already verifies them absent
  without writing).
- `make test-aws-local` is optional; LocalStack 4.14 is pinned because later images require an auth token.
