# Phase 3 completion report

Date: 2026-11-16. Branch: `phase-3`, base `master` (`809f745`, Phase 2 merge). Not pushed: no remote exists.
Not merged to `master`.

## Recommendation

**GO for Phase 3 implementation (fake/local evidence), CONDITIONAL; exit gate PENDING-SANDBOX (GATE-003).**
The native EKS access entry adapter, the worker hooks, cluster registration and allowlist, the EKS request /
review API and the UI are built and tested against an in-memory EKS fake (`ekfake`) and PostgreSQL. Codex said
NO-GO at `a027e2c`; its 6 HIGH findings are addressed in `dd9582d` (5 fixed, 1 mitigated with a documented AWS
API limit). One fix pass, no re-review, as the owner asked.

## Scope and requirement IDs

Targeted (fake/local evidence): EKS-001..003, ID-003 (EKS principal = mapped IAM user, live unique ID check),
TF-001 / GATE-001 (cluster and entry protect tag, admin selection), SEC-003, CORE-005, OPA-002 (EKS request
input, schema 4). Spec tests (fake): T-04, T-05, T-09, T-10, T-11, T-12, T-25, T-26.
Out of scope / deferred: IAM role principals, multi-account, Kubernetes-side verification (`kubectl auth
can-i`), namespace existence checks through the Kubernetes API. Per-ID status: `docs/requirements.md`.

## Owner decisions applied

- `master` branch; no GitHub remote (nothing created or pushed). River OSS only.
- Terraform-managed targets identified only by the admin discovery tag or admin UI selection (ADR-0012).
- Hard safety: no AWS/EKS call of any kind, no credentials, `~/.aws` never read. No Kubernetes RBAC or
  `aws-auth` edit is reachable (the client interface has no such call). Preexisting entries and associations are
  observed (`ALREADY_HAS_ACCESS`), never owned, changed or removed.

## What was built

| Area | Result | Key paths |
|---|---|---|
| EKS adapter | `eks.API` narrow interface (`*eks.Client` satisfies it; no `Update*`, node group, Fargate or Kubernetes call); key grammar (cluster / entry / association) and `DeriveParents`; access mode preflight (API, API_AND_CONFIG_MAP; CONFIG_MAP-only refused); STANDARD-only entries; entry created only when absent, tagged with creation evidence; exact policy ARN + scope matching; disassociate only the recorded scope; guarded entry cleanup with readback; discovery and reconcile (`EKS_ACCESS_MODE_UNSUPPORTED`, `EKS_ENTRY_RETAINED`) | `internal/providers/eks`, `eks/ekfake`, ADR-0017 |
| Worker | EKS target resolution (mapped IAM principal, derived parents), allowlist + scope check, overlapping incompatible scope `SCOPE_CONFLICT`, entry eligibility (broker-created, or discovered MANAGEABLE unprotected fresh), refcounted entry cleanup after REVOKED, association drift (`EKS_ASSOCIATION_CHANGED` / `_LOST`), per-entry lock, live IAM user check, fresh protect-tag check | `internal/jobs/eks.go`, `provision.go`, `revoke.go`, `reconcile.go` |
| API + policy | Admin cluster registration with allowlist (policy ARNs, namespaces, cluster scope), EKS request checks before policy, namespace warning (namespaces are never verified to exist), review view, EKS policy rules, input schema 4 | `internal/api/eks.go`, `policies/leasegate`, ADR-0018 |
| Storage | migration 00011 (`eks_config` on approved scopes), EKS worker queries | `migrations/00011_eks_cluster_config.sql`, `sql/queries/eks_worker.sql` |
| UI | EKS request form, approver review with namespace warning, admin cluster page | `apps/web/src/components/eks` |
| Dependencies | `aws-sdk-go-v2/service/eks` v1.105.6; license matrix and `THIRD_PARTY_NOTICES.md` updated | `go.mod` |

## Spec "done when" evidence (fakes, not sandbox)

| Done-when item | Test |
|---|---|
| Entry/policy association and safe expiry | `TestEKSLifecycleCreatesAndCleansEntry`, `TestEKSRequestApproveActiveExpireRevoked` (lifecycle), `TestEKSReadbackLag` |
| Preexisting entry preserved | `TestEKSPreexistingEntryPreserved`, `TestPreexistingEntryPreserved`, `TestEKSPreexistingEntryNeedsSelection` |
| Incompatible overlapping scope rejected | `TestEKSOverlappingScopeRejected`, `TestEKSPresentAssociation`, `TestEKSOverlappingScope` (API) |
| Node/system/TF targets blocked | `TestEKSBlockedTargets`, `TestNonStandardEntryBlocked`, `TestConfigMapOnlyBlocked`, `TestEKSFreshProtectTag` |
| Dependency tracking | `TestEKSSharedAssociation`, `TestEKSEntryRefcount`, `TestEKSEntryLockSerializes` |
| Drift | `TestEKSDrift`, `TestReplacementChangesHash` |

## Test commands and exit codes

Run once at `dd9582d` in the `phase-3` worktree (logs not committed):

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
`opa test` 52/52. `dist/leasegate version`: commit `dd9582d`, policy
`sha256:31c260129f9f998d8395339fca245223eb8572f9fe8b54ea19c9699ca6b10c98`, `ui=embedded`.
Not run: `test-aws-local`, `test-dex`, `release-proof`, `docs`, `build-chart`.

## Provider API actions performed

**None real.** Every EKS call went to `ekfake` and every IAM call to `iamfake` (in memory). No AWS endpoint
was contacted, no credentials exist, `~/.aws` was never read. Local Docker: throwaway digest-pinned
`postgres:18.7` (127.0.0.1, random port, unique name, removed on exit). Network: Go proxy and npm registry only.

## Codex review

Codex reviewed `master..a027e2c` read-only (its tests could not start in its sandbox; findings from source
tracing). Verdict **NO-GO**. Addressed in `dd9582d` with tests first:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| H1 | HIGH | Upsert can change a preexisting association before the conflict is detected | MITIGATED: every broker writer on an entry is serialized by the entry lock (H3), and absence is established by a fresh readback under that lock. EKS has no conditional association write, so an out-of-band writer racing that window cannot be prevented by the API; it is detected (`associatedAt != modifiedAt`) and held `AMBIGUOUS_OWNERSHIP` with a drift event and alert (`TestOverwriteDetected`). The residual is tracked below and needs sandbox confirmation |
| H2 | HIGH | Failure rollback in Apply deleted the entry without ownership/refcount checks | FIXED: Apply never deletes. Guarded, serialized cleanup is the only deletion path; a retained entry grants no policy and is reported `EKS_ENTRY_RETAINED`. Test `TestAssociateFailureKeepsEntry` |
| H3 | HIGH | Refcount and deletion not serialized against provisioning | FIXED: per-entry PostgreSQL session advisory lock, held by provisioning from readback through Apply and by cleanup from refcount through the delete readback. Test `TestEKSEntryLockSerializes` |
| H4 | HIGH | Mapping check ignored a recreated IAM user with the same ARN | FIXED: at preflight and before every APPLY write the worker resolves the live IAM user through the aws adapter (`awsiam.Provider.UserIs`); ARN and unique ID must equal the mapping, else `EXTERNAL_PREREQUISITE`; no aws adapter fails closed. Tests `TestEKSRecreatedIAMUserRefused`, `TestUserIs` |
| H5 | HIGH | Ownership hash could not tell a replacement association from ours | FIXED: the hash binds `associatedAt` and the entry's ARN and `createdAt`; a replacement differs, so revoke holds it ambiguous and drift reports it. Test `TestReplacementChangesHash` |
| H6 | HIGH | Fresh AWS protect tags discarded; gates used cached discovery evidence | FIXED: readbacks carry live cluster and entry tags; the cluster scope's protect tag is evaluated on them before APPLY, disassociation and entry deletion, alongside the cached guard and admin exclusions. Tests `TestEKSFreshProtectTag`, `TestObservedTags` |

ADR-0017 was updated to match (decisions 2, 4, 5 and consequences).

## Known limits and tracked backlog (not blocking)

- H1 residual: an out-of-band (non-broker) association write landing between the locked readback and
  `AssociateAccessPolicy` is overwritten by the upsert and only detected afterwards. No EKS API prevents it;
  confirm upsert timestamps on a real cluster (GATE-003).
- H5 residual: a replacement association created within the same timestamp resolution as ours, on the same
  entry, is indistinguishable (real `associatedAt` precision to be confirmed in the sandbox).
- The entry lock holds one pooled connection per in-flight EKS write; guard reads in cleanup use a second.
  Size the pool above worker concurrency.
- Fresh protect-tag check runs on the readback taken just before the mutation; a tag added in the
  sub-second gap before the write is caught only by the next discovery.
- Namespace scope is never verified against the Kubernetes API (warning only, by design: no Kubernetes access).
- IAM role principals, multi-account EKS and non-commercial partitions deferred.
- ADR-0017 and ADR-0018 are Proposed; owner acceptance pending.

## Blockers and exit gate

The spec 15 Phase 3 "done when" (sandbox: entry/policy association and safe expiry, preexisting entry
preserved, incompatible overlapping scope rejected, node/system/TF targets blocked) is **PENDING-SANDBOX
(GATE-003)**. It needs an owner-provided AWS account with an EKS cluster in API or API_AND_CONFIG_MAP mode and
written mutation authorization. Still open from earlier phases: GATE-002 (IAM sandbox), repo creation,
Round 38 confirmation, legal review of BSL.
