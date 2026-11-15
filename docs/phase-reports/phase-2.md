# Phase 2 completion report

Date: 2026-11-15. Branch: `phase-2`, base `master` (`b32a386`, Phase 1 merge). Not pushed: no remote exists.
Not merged to `master`.

## Recommendation

**GO for Phase 2 implementation (fake/local evidence), CONDITIONAL; exit gate PENDING-SANDBOX.** The AWS IAM
adapter, the IAM request/review/approval API, the configuration entrypoint and the UI are built and tested
against an in-memory IAM fake. Codex said NO-GO; its 4 HIGH and 3 MEDIUM findings are fixed in `a0e9d04`.
There was one fix pass and no re-review, as the owner asked (deliverables over review loops). The spec 15
"done when" gate needs a real sandbox account and is not passed.

## Scope and requirement IDs

Targeted (fake/local evidence): IAM-001..006, ID-003, TF-001 (admin selection API/UI), SEC-003, CORE-005,
OPA-001..003 (configuration entrypoint, IAM review input), GATE-001 (IAM discovery tags, fake).
Spec tests (fake): T-04, T-05, T-06, T-07, T-08, T-26, T-30.
Out of scope / deferred: broker-created temporary roles (matrix I10), multi-account mapping, non-commercial
partitions, emergency aws review path, EKS/GitHub providers. Per-ID status: `docs/requirements.md`.

## Owner decisions applied

- `master` branch; no GitHub remote (nothing created or pushed).
- Terraform-managed targets identified only by the admin discovery tag or admin UI selection (ADR-0012).
- Round 38 hold default is PROPOSED (not owner-confirmed). River OSS only.
- Hard safety: no AWS call of any kind, no credentials, `~/.aws` never read. Trust policies are never edited;
  preexisting attachments/memberships are observed (`ALREADY_HAS_ACCESS`), never owned or removed.

## What was built

| Area | Result | Key paths |
|---|---|---|
| IAM adapter | `awsiam.API` narrow interface (the real `*iam.Client` satisfies it; no trust, credential, inline-policy or group/role attachment write exists); key grammar; discovery of users/groups/roles/policies with unique IDs, tags and review metadata; user managed-policy attach/detach, group membership, broker-owned custom policy, role-assume (broker `sts:AssumeRole` policy, trust read only); readback before ACTIVE/REVOKED; broker-policy reconcile (external attachment, extra versions, orphan) | `internal/providers/awsiam`, `awsiam/iamfake`, ADR-0015 |
| Policy analysis | SDK-free parser/canonicalizer, static analysis (wildcards, NotAction/NotResource, conditions, privilege escalation, broader than requested), trust analysis, advisory simulator hook, residual classification | `internal/iampolicy`, `awsiam/review.go` |
| Worker | AWS target resolution (mapped unique ID, derived parents), review rebuilt and bound to the approval at preflight and before every APPLY write, active-mapping recheck before every write, broker-policy protection check before revoke, discovery of approved scopes | `internal/jobs/awsiam.go`, `provision.go`, `revoke.go`, `discover.go` |
| API + policy | IAM requests with hard checks before policy, review digest + acknowledgment binding at approval, admin scope registration, resource selection (evidence-digest echo), identity mapping; `data.leasegate.configuration.decision`; input schema 3; residual exposure on grant list and detail | `internal/api/{iam,admin,catalog,grants}.go`, `policies/leasegate/configuration`, ADR-0016 |
| Storage | migration 00010 (approval IAM review digest + acknowledgment), sqlc queries for admin configuration and AWS mapping | `migrations/00010_iam_review.sql`, `sql/queries/{admin,awsiam}.sql` |
| UI | IAM request form (JSON + guided), approver review with acknowledgment, admin scopes/resources/identity mappings, grant residual note | `apps/web/src/components/{iam,admin}` |
| Ops | AWS provider config (account, region, optional loopback endpoint; never secrets), Helm env names, optional `make test-aws-local` (digest-pinned LocalStack, dummy creds, 127.0.0.1; not part of `make test`) | `internal/config`, `deploy/helm`, `scripts/test-aws-local.sh` |
| Dependencies | `aws-sdk-go-v2` v1.48.0, `config` v1.33.18, `service/iam` v1.66.0, `smithy-go` v1.28.9 (sts indirect v1.52.0); license matrix and `THIRD_PARTY_NOTICES.md` updated | `go.mod` |

## Test commands and exit codes

Run once at `a0e9d04` in the `phase-2` worktree (logs not committed):

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-policy` | 0 |
| `make test-integration` | 0 |
| `make security` | 0 |
| `make build` | 0 |

`make test-integration` ran every integration package twice (headless and `embedded_ui`), all `ok`;
`opa test` 52/52. `dist/leasegate version`: commit `a0e9d04`, policy
`sha256:628122ccad27a276fb41a9092e1cc833377539aaaac1795af024031d259829f6`, `ui=embedded`.
`make test-aws-local` (optional) was not part of this run.

## Provider API actions performed

**None real.** Every IAM call went to `iamfake` (in memory). No AWS endpoint was contacted, no credentials
exist, `~/.aws` was never read. Local Docker: throwaway `postgres:18.7` (digest-pinned, 127.0.0.1, random
port, removed on exit). Network: Go proxy and npm registry only.

## Codex review

Codex reviewed the merged Phase 2 branch (read-only sandbox; its focused Go tests could not start there, so
findings were from source tracing). Verdict **NO-GO**. Fixed in `a0e9d04` with tests first:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| H1 | HIGH | Broker policies bypassed protection checks on revoke (not among the edge's canonical parents) | FIXED: before detach, version deletion and delete, the worker checks the discovered broker policy: a protect tag or admin `EXCLUDED` holds `REVOKE_GUARD_DENIED` with an alert. Test `TestAWSProtectedBrokerPolicyNeverRemoved` (tag, EXCLUDED) |
| H2 | HIGH | The policy's operation tag was treated as proof the attachment was ours | FIXED: the tag proves the policy only and is no longer `CreatedByOperation`; ownership of the attachment needs the APPLY's recorded outcome, else `AMBIGUOUS_OWNERSHIP` hold. Tests `TestAWSPolicyTagNeverProvesAttachment`, `TestCustomPolicyLifecycle` |
| H3 | HIGH | Approval digest validated only at preflight | FIXED: the live review is rebuilt and bound to the approval immediately before every APPLY write, retries included; mismatch blocks `SCOPE_CONFLICT`, op `NOT_APPLIED`. Test `TestAWSReviewRecheckedAtApply` |
| H4 | HIGH | APPLY accepted a revoked identity mapping | FIXED: every APPLY write requires the beneficiary's active mapping naming the principal recorded on the operation; the revoked mapping is used only for revocation. Test `TestAWSApplyRequiresActiveMapping` |
| M1 | MED | Residual disclosure used current permissions, not historical exposure | FIXED (conservative): a grant that was ever active discloses the 12 h STS maximum. Per-grant historical bounds are not persisted (backlog) |
| M2 | MED | Allow + `NotAction` hid the STS residual | FIXED: any Allow `NotAction` statement is worst-case STS (12 h). Test in `TestBuildReview` |
| M3 | MED | Grants screen never received residual disclosure | FIXED: list responses carry `residual_exposure` for AWS grants; OpenAPI and generated types updated. Test in `TestIAMApprovalBindsReviewDigest` |

ADR-0015 was updated to match (decisions 4, 6, 8).

## Known limits and tracked backlog (not blocking)

- Residual precision: persist per-grant residual bounds (role max session at issue, STS eligibility seen
  while active) so user-direct grants without STS are not over-disclosed as 12 h.
- Grant list does one request read per AWS row (and a review rebuild before activation), bounded by the
  page limit.
- The H4 recheck guards the write; a write that already landed before a mapping was revoked still verifies
  to ACTIVE and is then revoked normally (no fresh-mapping check at verify).
- Crash after an attach/membership write and before the recorded outcome holds `AMBIGUOUS_OWNERSHIP`
  (IAM attachments carry no creation evidence; manual review).
- Unattached AWS managed policies are not discovered, so they cannot be requested until attached somewhere.
- Emergency aws grants have no approval digest and block `SCOPE_CONFLICT`.
- Broker-created temporary roles (I10), multi-account and non-commercial partitions deferred.
- ADR-0015 and ADR-0016 are Proposed; owner acceptance pending.

## Blockers and exit gate

The spec 15 Phase 2 "done when" (authorized sandbox: full apply/verify/expire/verify revoke, two-grant
overlap safety, no deletion of preexisting memberships, no Terraform writes, accurate STS residual warning)
is **PENDING-SANDBOX (GATE-002)**. It needs an owner-provided AWS sandbox account and written mutation
authorization. Still open: repo creation, Round 38 confirmation, legal review of BSL.
