# Phase 1 completion report

Date: 2026-11-15. Branch: `phase-1`, base `master` (`ee5bf91`, Phase 0 merge). Not pushed: no remote exists.
Plan: local `docs/phase-1-plan.md` (not committed).

## Recommendation

**GO for Phase 1 exit (local/mock evidence), CONDITIONAL.** All Phase 1 done-when criteria are proven locally
against the mock provider. Codex said NO-GO at `7f988a5`. Its 2 HIGH and 3 MEDIUM findings are fixed; one late
fix (`80ea854`) has not been through a second verifier pass, because the owner asked for deliverables over
more verification rounds. Real-provider gates GATE-002..005 remain PENDING.

## Scope and requirement IDs

Targeted (mock/local evidence): CORE-004 (portal notifications, role-scoped audit read), CORE-005, CORE-006,
CORE-007 (instrumented only), ID-001, ID-002, ID-004, FLOW-001, FLOW-002 (rejection reason), FLOW-004, FLOW-005,
TF-001, SEC-001, SEC-003, OPA-001..003, OPS-001, OPS-002, REL-001 (workflows locally linted), GATE-006.
Spec tests (mock): T-01, T-02, T-04, T-05, T-13, T-24, T-25, T-26, T-28, T-29, T-31, T-32.
Out of scope: Slack/Jira/email, real IAM/EKS/GitHub adapters, extension, approval timeout sweeper, drift scans,
admin resource-selection endpoint/UI (schema + dev seed only), catalog UI, signing/publishing, browser E2E.
Per-ID status: `docs/requirements.md`.

## Owner decisions applied

- Terraform-managed targets identified only by an admin discovery tag or admin UI selection; no TF state
  ingestion (owner, 2026-11-15; ADR-0012). Tag wins; edges inherit the worst parent class; stale evidence holds.
- Proposed defaults (not owner-confirmed): Round 38 hold + `REVOKE_OVERDUE`/`AMBIGUOUS_OWNERSHIP` + alert;
  stale evidence at expiry holds revoke; River OSS only (ADR-0004).
- `AGENTS.md`/`CLAUDE.md` stay owner-local; conventions in `CONTRIBUTING.md`.

## What was built

| Area | Result | Key paths |
|---|---|---|
| Foundation | typed request/grant transition tables, Goose migrations 00001-00008 (uuidv7 PKs, CHECK enums, immutability/append-only triggers), sqlc store, audit hash chain + outbox + policy decision writer, provider contract (spec 9.1), config | `internal/domain`, `migrations/`, `internal/storage/postgres`, `internal/audit`, `internal/providers`, `internal/config`, ADR-0008 |
| API + authz | `/api/v1` OpenAPI-driven routes, session required, CSRF + Idempotency-Key + body bound + per-actor rate limit on writes, OPA request/approval/provision entrypoints, Go hard checks (on-behalf admin-only, self-approval allowlist, duration bounds, version 409, reject reason, emergency cap, server-derived resource keys), stable error codes without internal identifiers | `internal/api`, `api/openapi.yaml`, `internal/policy`, `policies/`, ADR-0009 |
| Auth | OIDC code flow to server-side sessions (`__Host-` cookie, hashed tokens, rotation, idle/absolute TTL), HMAC-derived CSRF, Google Directory group verifier, role freshness against the real lookup time, login/logout/denial audit with HMAC pseudonyms, redacting logger | `internal/auth/**`, ADR-0010, ADR-0013 |
| Worker | River OSS provision/revoke/recover/reconcile/discover/janitor jobs; per-edge serialization; write-proof before owning an edge; readback before ACTIVE/REVOKED; shared-edge refs (RELEASED vs REVOKED); invitation cancel + verify; SQL overdue/at-risk detector; outbox dispatcher; dead-letter archive; `worker`/`migrate`/`doctor` subcommands | `internal/jobs`, `internal/providers/mock`, `cmd/leasegate`, ADR-0004, ADR-0014 |
| Observability + dev | slog redaction, `leasegate_*` metrics + DB gauges, `/health/live` and `/health/ready`, `make dev` (Postgres + Dex + serve + worker + Vite), Helm env/secret wiring for both frontend modes | `internal/observability`, `scripts/dev.sh`, `deploy/` |
| CI + docs | 6 workflows (test, security, build, release, docs, codeql) with SHA pins, least privilege, signed-tag and master-ancestry release gate, build/publish token split; dependabot, CODEOWNERS, CONTRIBUTING (DCO + GPG), SECURITY, branded README, Hugo/Hextra docs | `.github/`, `docs/content`, ADR-0011 |
| UI | signed-in/out views, request list with honest FLOW-005 labels, generated OpenAPI types, same-origin CSRF client; byte-identical embedded/standalone bundles | `apps/web` |

`make dev` was run end to end once: Dex login, request, approval, worker reached ACTIVE, and a
protected target got 403 `PROTECTED_TERRAFORM`.

## Test commands and exit codes

See `docs/validation-log.md` (Phase 1 section). The full checklist (including `release-proof` and `docs`) passed
from a fresh clone at `8dad2de`; the final core run at the Codex-fix merge is recorded there.

## Provider API actions performed

**None.** Mock provider only. Local Docker: `postgres:18.7`, Dex `v2.46.1` (digest-pinned); containers removed.
Network: Go proxy, npm registry, read-only image digest lookups; one unauthenticated read of the public Dex
releases API during dependency refresh. Nothing pushed or published.

## OPA policy revision

Bundle digest at `8dad2de`: `sha256:c2f28a99aefbd7bf21710866c76c0eeaa278f5880c21dca991d66234708e9c0c`
(policy input schema 2; approval/provision entrypoints). Final digest at `b733f1f` (adds verified-edge sharing,
Codex #3): `sha256:8849315756df20da36effb6e87b69c9b4ad2353751daf705c622c75525dd6ae2`. `opa test` and Regal clean.

## Reviews

- Per-workstream independent verifiers (W1-W6), then a hardening round (5 groups) and a residual round
  (4 groups), each verified before merge.
- **Codex** CLI 0.164.0, `codex exec -s read-only`, reviewed `master..7f988a5`. Verdict **NO-GO**:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| 1 | HIGH | `SENT` marker treated as proof of broker creation | FIXED `34a1c6a`, `82d8e7d`: ownership needs this op's successful Apply + matching readback, or provider creation evidence; otherwise OBSERVED + AMBIGUOUS hold |
| 2 | HIGH | Invitation rollback marked REVOKED without cancelling the invitation | FIXED `9d9cae9`, `80ea854`: cancel + verify absence before REVOKED, including after an ambiguous hold; late accept creates no active grant |
| 3 | MED | Shared-edge path unreachable under the production authorizer | FIXED `52284be`, `326f979`: explicit authorization to share an exact verified broker-owned edge matching the grant's expected post-state |
| 4 | MED | Cached group answers got a fresh verification time | FIXED `201f707`: real lookup time carried into session role freshness |
| 5 | MED | Auth errors bypassed the redacting logger | FIXED `1a8ae1a`: app logger injected, failures logged by class |

Verification of the Codex fixes: the session fixes were approved by two verifiers. The worker fixes went
through two verify rounds; the last round's remaining HIGH (invitation left live after an ambiguous hold) was
fixed in `80ea854` with a test, but that fix has not had a second verifier pass. No Codex re-review (one Codex
review per phase).

## Known limits and tracked backlog (not blocking)

- Mock-only evidence for CORE-005/007 and T-04/05/13/25/26/32; real providers may lack creation evidence, in
  which case crash-window recovery holds instead of adopting (ADR-0014).
- Worker re-checks the requester's recorded roles, not a fresh directory lookup.
- Approver group is fixed in the policy bundle until the Phase 2 configuration entrypoint.
- Admin resource selection has no endpoint/UI yet (Phase 2).
- Audit chain is tamper-evident, not tamper-proof against a DB superuser (off-platform checkpoint: Phase 6).
- CI never ran on GitHub; `actions/download-artifact` pin and Trivy action inputs must be verified online
  before the first tag.
- Low findings from the verifiers (comment/log consistency, license doc to-do, assert_structure comment lines).

## ADRs

0008 schema | 0009 API authz | 0010 sessions/CSRF | 0011 local-only CI | 0012 ownership via tag/admin selection
(owner decision) | 0013 denial pseudonyms | 0014 invitation creation evidence. 0004 updated.

## Blockers and next-phase gate

Phase 2 (AWS IAM) can be implemented against fakes/local AWS SDK stubs. Its exit gate ("authorized sandbox shows
full apply/verify/expire/verify revoke") needs owner-provided AWS sandbox account + written mutation authorization.
Still open: repo creation, Round 38 confirmation, legal review of BSL.
