# ADR-0019: GitHub organization, repository and team adapter

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 4 workstream A; owner to accept)
- Requirements: GH-001, GH-002, GH-004..GH-011, GH-013, GH-015, GH-017..GH-025, CORE-005, ID-003, SEC-003,
  TF-001, T-13..T-23, T-25; GATE-004/GATE-005 PENDING-SANDBOX
- Evidence: `internal/providers/github` (`api.go`, `client.go`, `provider.go`, `ghfake`), `internal/jobs/github.go`,
  `internal/jobs/github_integration_test.go`, `sql/queries/github_worker.sql`, `internal/config/github_app.go`

## Context

Phase 4 adds GitHub org, repository and team access (spec 4.3, 9.4, 9.5). No GitHub App, org or token exists:
every test talks HTTP to the in-memory `ghfake` through the real go-github client, and PostgreSQL. GitHub's
collaborator and membership writes are upserts, a collaborator PUT for a non-member creates an invitation (201)
while a member is added directly (204), a team membership PUT for a non-member sends an org invitation, and
invitations carry no idempotency or creation token.

## Decision

1. **Narrow client.** `github.API` is keyed by immutable numeric ids; `github.Client` implements it over
   go-github v93. Its only writes are collaborator add/remove, invitation delete, team member add/remove, team
   create/delete and a team repository add. There is no org membership or org invitation write
   (`TestAPIHasNoOrgMembershipWrite`): LeaseGate can never invite anyone to an org or remove them (GH-017/018).
2. **App auth.** An RS256 App JWT signed with stdlib crypto (no ghinstallation dependency) mints installation
   tokens, cached in memory per installation. The installation for an org is the approved scope's `external_id`
   only (`jobs.GitHubInstallation`); an unapproved org gets no token. The private key is configured only on the
   worker (`LEASEGATE_PROVIDERS_GITHUB_{ENABLED,APP_ID,PRIVATE_KEY(_FILE),ENDPOINT}`); `leasegate serve` refuses
   to start with it set, and no token or key is ever logged or returned.
3. **Registry.** Discovery lists App installations and inserts each new org as a `pending` scope with its
   installation id (GH-002); a pending row follows a reinstall; approval is an admin action (workstream B). An
   approved org whose installation id changed raises `GITHUB_INSTALLATION_CHANGED`, and every write on that org
   is refused (SCOPE_CONFLICT) until the drift is reviewed.
4. **Absent before write, never over.** Every write runs on a fresh readback under the worker's guard,
   ownership and config checks: a present direct collaborator, any open invitation for the user, or a present
   team membership is NOOP_ALREADY_PRESENT or a refusal, never written over (GH-011, T-15, T-16). Preexisting
   access is ALREADY_HAS_ACCESS (OBSERVED, never removable).
5. **Invitation evidence (ADR-0014).** A 201 records INVITED with the invitation id. In `invited`,
   `verifyApply` and rollback adoption the worker passes the recorded id in `op.Precondition.Invitation`; the
   adapter attributes a pending invitation with that id to the op. Once the invitation is gone GitHub offers no
   attributable acceptance evidence (an administrator may have cancelled it and added the user directly), so a
   collaborator then present is never attributed (Codex P4 H5): the grant is held AMBIGUOUS_OWNERSHIP for admin
   review, never ACTIVE and never removed automatically. Without the recorded id nothing is attributed
   (SEC-003). The invitation deadline defaults to 24h (owner decision 2026-11-29; `LEASEGATE_JOBS_INVITE_TTL`, > 0 and <= 720h). Past its stored deadline an invitation is never recorded accepted; the reconciler rolls it back
   (Codex P4 M1). Expiry cancels the invitation (DELETE, only an open invitation of the key's user on the key's
   repo); an acceptance racing the cancellation is held for review, not removed (T-14). Backlog: attributable
   acceptance evidence (e.g. org audit log `repository_invitation.accept`) to make outside-collaborator grants
   ACTIVE automatically.
6. **Org membership and policy.** Team and temp team writes need a live `state=active` org membership read
   immediately before the PUT (else `ErrOrgMembership`, a permanent refusal before any write). The PUT's
   returned membership state must be `active`; otherwise (membership lost after the read: GitHub has invited
   the user to the org) the team membership is removed at once and the write refused `ErrOrgMembership`, which
   alerts an administrator to cancel the org invitation (Codex P4 H6). Residual risk: the read-then-PUT window
   cannot be closed through the REST API. Owner-accepted residual risk (2026-11-29, option (a): pre-check active membership, require the PUT to return `active`, else remove membership and alert); revisit at the sandbox gate (GATE-004). EMU orgs (no invitations) or disabling team writes close it. A direct
   collaborator who is not a member needs the org's `allow_outside_collaborators`. A GitHub 403/422 (org
   policy) is permanent. Each of these blocks the grant EXTERNAL_PREREQUISITE and emits a
   `github.admin_action_required` outbox alert (GH-020/021, T-20/T-21).
7. **Teams.** An IdP-synced team (team-sync group mappings or external groups; any non-404 failure reading
   them fails closed as synced) is never mutated (T-19). An existing team's repositories are never changed; its
   computed scope (including ancestor teams) is bound by the approval (its digest in the approval's review
   digest column) and recorded with the verified edge; the worker requires the complete live scope to equal the
   approved one before any write, else SCOPE_CONFLICT and a new approval (Codex P4 H1), and to reach every
   requested repo at an allowed permission. A broker temp team is never requested or written as an ordinary
   team (H7). Membership is removed only while its role is still `member`.
8. **Temporary teams.** One shared team per (repo, permission), slug `leasegate-tmp-<repo>-<perm>`, created
   secret and root with `leasegate:operation-id=<op>` in its description; the worker trusts a present team only
   when that op is one of its own GitHub APPLY operations on the team's member edges and that op's verified
   assignment recorded the team's immutable id (a slug recreated with a copied marker is not ours; Apply and
   cleanup are handed that id; Codex P4 H4). A temp team that is IdP synced, or whose discovered team resource
   is tag protected or explicitly EXCLUDED by an administrator, is never written, revoked or deleted: an exclusion
   overrides broker ownership (H2/H3). The repo is added at
   exactly the key permission, only on such a team. Writes and cleanup are serialized by a per-team advisory
   lock. After REVOKED (never gating it) the team is deleted only with no other live grant or assignment, fresh
   unprotected org/repo evidence, creator evidence, no member, no child team and no other repository; delete is
   confirmed by readback 404 and audited. Otherwise `GITHUB_TEMP_TEAM_RETAINED` for review (T-22).
9. **Protect tag.** A repo's tags are its custom properties plus `topic:<t>`=`true`; the org's protect tag is
   checked against discovery and again on the live readback before every write and removal (TF-001). Orgs and
   teams have no tags: admin selection only (ADR-0012).
10. **Drift.** Reconcile and the worker's readback report `GITHUB_PERMISSION_CHANGED`, `GITHUB_ACCESS_LOST`,
    `GITHUB_TEAM_SCOPE_CHANGED` (T-18), `GITHUB_TEMP_TEAM_EXTERNAL` (members we do not hold, other repos,
    child teams) and `GITHUB_INSTALLATION_CHANGED`. Nothing is restored or removed because of drift.

## Consequences

- No webhook: polling is authoritative (deferred). Custom repository roles and `admin` are never grantable.
- Temp teams cover one repository each. EMU-specific direct-add behaviour, plan-dependent team-sync responses
  and GitHub App permission sets are UNVERIFIED until the sandbox.
- `GITHUB_INVITATION_EXTERNAL` is reserved: an open invitation we did not record currently blocks the grant
  (EXTERNAL_PREREQUISITE) without a drift row.
- The Helm chart reserves the GitHub variables but does not wire a worker-only key mount yet (like AWS/EKS).
