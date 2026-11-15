# Phase 4 completion report

Date: 2026-11-16. Branch: `phase-4`, base `master` (`37fabc7`, Phase 3 merge). Not pushed: no remote exists.
Not merged to `master`.

## Recommendation

**GO for Phase 4 implementation (fake/local evidence), CONDITIONAL; exit gate PENDING-SANDBOX (GATE-004).**
The GitHub App adapter, the worker hooks, the discovered-and-approved org registry, the GitHub identity link,
the request/review API and the UI are built and tested against an httptest GitHub API server (`ghfake`,
spoken to through the real go-github client) and PostgreSQL. Codex said NO-GO at `6ce682a`; its 7 HIGH
findings and 1 MEDIUM are addressed in `34270b6` (6 HIGH fixed, 1 HIGH mitigated with a documented GitHub API
limit, the MEDIUM fixed). One fix pass, no re-review, as the owner asked.

## Scope and requirement IDs

Targeted (fake/local evidence): GH-001..025 (spec 9.4; matrix rows H1-H*), ID-003 (GitHub principal = the
immutable GitHub user id bound by the OAuth link), TF-001 / GATE-001 (repo protect tag as custom property or
`topic:`; org/team admin selection), SEC-003, CORE-005, OPA-002 (GitHub request input). Spec tests (fake):
T-13, T-14, T-15, T-16, T-18, T-19, T-20, T-21, T-22, T-23. Out of scope / deferred: webhooks (polling is
authoritative), custom repository roles and `admin`, enterprise-level teams, attributable invitation
acceptance (see backlog). Per-ID status: `docs/requirements.md`.

## Owner decisions applied

- `master` branch; no GitHub remote (nothing created or pushed). River OSS only.
- Terraform-managed targets identified only by the admin discovery tag/topic or admin UI selection (ADR-0012).
- Hard safety: no GitHub API call of any kind (no tokens exist, no App installed, `api.github.com` never
  contacted). The `github.API` interface has no org-membership write. Preexisting collaborators and team
  memberships are observed (`ALREADY_HAS_ACCESS`), never claimed, changed or removed. The App private key is
  worker-only configuration (ADR-0019); the API and frontend never hold provider write credentials.

## What was built

| Area | Result | Key paths |
|---|---|---|
| GitHub adapter | Narrow `github.API` over go-github with App JWT -> installation tokens per approved org; key grammar on immutable numeric ids (org, repo, team, user) with node ids recorded; direct collaborator add/remove (201 = INVITED with invitation id, 204 = APPLIED); invitation cancel only for the key's user and repo; existing-team membership (IdP-synced never mutated, active org member required); broker temp team `leasegate-tmp-<repo>-<perm>` (secret, root, operation marker), repo permission and membership; guarded cleanup; discovery and reconcile | `internal/providers/github`, `github/ghfake`, ADR-0019 |
| Worker | Installation lookup from the approved scope only; mapping check at preflight and every APPLY write; org config allowlist, outside-collaborator policy, live protect tag, approved team scope digest, temp team ownership by immutable id + exclusion + IdP sync; per-temp-team advisory lock; invitation lifecycle (INVITED, deadline, cancel + verify); refcounted temp team cleanup; drift (`GITHUB_PERMISSION_CHANGED`, `_ACCESS_LOST`, `_TEAM_SCOPE_CHANGED`, `_TEMP_TEAM_EXTERNAL`, `_TEMP_TEAM_RETAINED`, `_INSTALLATION_CHANGED`); admin alerts (`github.admin_action_required`) | `internal/jobs/github.go`, `provision.go`, `revoke.go`, `reconcile.go` |
| API + policy | Org registry (installations discovered -> pending scope -> admin approval with config); GitHub OAuth identity link binding the Google identity to the immutable GitHub user id; request checks and review view (requested vs computed team scope, broader-repo warning with acknowledgment digest, pending-invitation and effective-access warnings); GitHub policy rules | `internal/api/github*.go`, `policies/leasegate`, ADR-0020 |
| Storage | migration 00012 (GitHub config, identity link state), GitHub worker queries | `migrations/00012_github.sql`, `sql/queries/github_worker.sql` |
| UI | GitHub request form, approver review, identity link, org approval and drift pages | `apps/web/src/components/github` |
| Dependencies | `github.com/google/go-github/v93` v93.0.0 (+ `go-querystring` v1.2.0); license matrix and `THIRD_PARTY_NOTICES.md` updated | `go.mod` |

## Spec "done when" evidence (fakes, not sandbox)

| Done-when item | Test |
|---|---|
| Invitation not ACTIVE until accepted and verified | `TestGitHubInvitationNotActiveUntilAccepted`, `TestGitHubInvitationDeadline`, `TestGitHubInvitationAcceptedPastDeadline`, `TestInvitationAcceptanceEvidence`, lifecycle `TestGitHubRequestApproveActiveExpireRevoked` |
| Existing direct/team access preserved | `TestGitHubPreexistingPreserved`, `TestGitHubDuplicateTeamAccessPreserved`, `TestCollaboratorNeverWritesOverExisting`, `TestExistingTeamMembership` |
| Temp team created/removed with dependencies clear | `TestGitHubTempTeamLifecycle`, `TestTempTeamLifecycle`, `TestTempTeamReplacedNotReused`, `TestTempTeamIDPSyncedNeverMutated`, `TestGitHubTempTeamExcluded` |
| Org membership prerequisites BLOCK, never auto-invite | `TestGitHubOrgMembershipBlocks`, `TestTeamOrgMembershipBlocks`, `TestAddTeamMemberPendingTakenBack`, `TestAPIHasNoOrgMembershipWrite` |
| TF and external duplicates protected | `TestGitHubProtectTopic`, `TestGitHubIdPSyncedTeam`, `TestGitHubBrokerTeamAsOrdinaryTeam`, `TestGitHubTeamScopeChangedAfterApproval`, `TestGitHubTeamScopeDrift` |

## Test commands and exit codes

Run once at `34270b6` in the `phase-4` worktree (logs not committed):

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
`opa test` 55/55. `dist/leasegate version`: commit `34270b6`, policy
`sha256:5a795a089d43f31454413460935ec403bee82509bf845748c41354d3470a56e4`, `ui=embedded`.
Not run: `test-aws-local`, `test-dex`, `release-proof`, `docs`, `build-chart`.

## Provider API actions performed

**None real.** Every GitHub call went to `ghfake` (httptest on 127.0.0.1) through go-github; no GitHub
endpoint was contacted, no token or App exists. Local Docker: throwaway digest-pinned `postgres:18.7`
(127.0.0.1, random port, unique name, removed on exit). Network: Go proxy and npm registry only.

## Codex review

Codex reviewed `master..6ce682a` read-only (findings from source tracing; its runtime tests were not run).
Verdict **NO-GO**. Addressed in `34270b6` with tests first:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| H1 | HIGH | Provisioning did not bind the live team scope to the approved review | FIXED: the approval records the digest of the team's complete computed scope (review digest column); the worker requires the live scope digest to match at preflight and before every APPLY write, else `SCOPE_CONFLICT` (new approval). Tests `TestGitHubTeamScopeChangedAfterApproval`, `TestGitHubTeamReview` |
| H2 | HIGH | Temp teams bypassed their own admin exclusion | FIXED: before every write, revoke and cleanup the resolved team's resource record is checked; tag protected or an explicit non-MANAGEABLE selection refuses (exclusion overrides broker ownership). Test `TestGitHubTempTeamExcluded` |
| H3 | HIGH | Temp-team reads omitted IdP sync | FIXED: temp team readback reads sync status; Apply, Revoke, VerifyApply match, worker checks and cleanup fail closed when synced (`RetainSynced`). Test `TestTempTeamIDPSyncedNeverMutated` |
| H4 | HIGH | Temp-team ownership relied on mutable slug + description marker | FIXED: ownership requires the creator operation's verified assignment to have recorded the same immutable team id; the worker passes its recheck readback to Apply and the id to `CleanupTempTeam`, which refuse any other team. Test `TestTempTeamReplacedNotReused` |
| H5 | HIGH | Missing invitation treated as proof of acceptance | FIXED (fail closed): a collaborator present after the invitation is gone is never attributed; the grant is held `AMBIGUOUS_OWNERSHIP` for admin review, never ACTIVE, and the rollback never removes it. Tests `TestInvitationAcceptanceEvidence`, `TestGitHubInvitationNotActiveUntilAccepted`, `TestGitHubInvitationDeadline`, lifecycle test. Consequence: outside-collaborator grants need admin resolution after acceptance (backlog) |
| H6 | HIGH | Org-membership check and team membership PUT are separate; result discarded | MITIGATED: the PUT's returned state must be `active`; otherwise the team membership is removed at once and the write refused `ErrOrgMembership` (admin alert to cancel the org invitation). The read-then-PUT window cannot be closed through the REST API (no conditional write, no org setting preventing it). Test `TestAddTeamMemberPendingTakenBack` |
| H7 | HIGH | Cleanup dependencies/locking omitted ordinary team-member grants on a broker team | FIXED: a broker temp team (slug prefix or marker) is refused as an ordinary team at request (API), preflight and Apply, so only the temp-team path (locked, refcounted) mutates it. Tests `TestGitHubBrokerTeamAsOrdinaryTeam`, `TestBrokerTeamNotAnOrdinaryTeam` |
| M1 | MEDIUM | Invitation acceptance did not check the stored deadline | FIXED: at or past the deadline the worker never records acceptance and leaves the grant to the expiry rollback. Test `TestGitHubInvitationAcceptedPastDeadline` |

ADR-0019 was updated to match (decisions 5-8).

## Codex usage

Usage before the fix pass (`codex-usage.sh`): primary 37.0%, secondary 43.0%. No fix was delegated to Codex
in this pass (fixes were small and interdependent); the only Codex run was the phase review.

## Known limits and tracked backlog (not blocking)

- H5 consequence: GitHub exposes no attributable acceptance evidence through the App REST API, so an
  accepted outside-collaborator invitation is held for admin review instead of becoming ACTIVE. Add evidence
  (org audit log `repository_invitation.accept` on GitHub Enterprise Cloud, or an App webhook correlated with
  the invitation id) and an admin "adopt" action to restore automatic activation.
- H6 residual: org membership lost between the live check and the team membership PUT makes GitHub send an
  org invitation before LeaseGate can react; detected and taken back, admin alerted. Closed only by EMU orgs or
  an owner decision to disable team writes. Confirm the pending-state response in the sandbox (GATE-004).
- H4: a second grant reusing a temp team before the creator grant verified its assignment is refused
  (`OWNERSHIP_UNKNOWN`) instead of waiting; retry after verification.
- The approved team scope digest lives in the approvals review digest column (shared with the IAM review);
  a dedicated column can follow if both reviews ever apply to one request.
- The temp team lock holds one pooled connection per in-flight GitHub temp-team write; size the pool above
  worker concurrency.
- No webhooks: polling is authoritative. Custom repository roles and `admin` are never grantable.
- ADR-0019 and ADR-0020 are Proposed; owner acceptance pending.

## Blockers and exit gate

The spec 15 Phase 4 "done when" (sandbox: invitation not ACTIVE until accepted/verified, existing access
preserved, temp team created/removed with dependencies clear, org membership prerequisites block, TF and
external duplicates protected) is **PENDING-SANDBOX (GATE-004)**. It needs an owner-provided GitHub sandbox
organization, a GitHub App installed on it (App id + private key in worker configuration only), and written
mutation authorization. Still open from earlier phases: GATE-002 (IAM sandbox), GATE-003 (EKS sandbox), repo
creation, Round 38 confirmation, legal review of BSL.
