# Phase 5 completion report

Date: 2026-11-16. Branch: `phase-5`, base `master` (`f9569ac`, Phase 4 merge). Not pushed: no remote exists.
Not merged to `master`.

## Recommendation

**GO for Phase 5 implementation (fake/local evidence), CONDITIONAL; exit gate PENDING-TENANT (real Slack,
Jira and SMTP).** Portal, Slack and Jira intake, portal and Slack approvals, email notifications, approval
timeouts and reminders, emergency caps, extension and surrender are built and tested against httptest
Slack/Jira servers, a digest-pinned Mailpit container and PostgreSQL. Codex said NO-GO at `38c93fd`; its
1 HIGH and 4 MEDIUM findings are fixed in `e095f29` and `0a99d5c` (fixture follow-up `2325315`). One fix pass, no re-review,
as the owner asked.

## Scope and requirement IDs

Spec section 15 Phase 5 and section 3.2 (Web/Slack/Jira workflow). Targeted (fake/local evidence):
FLOW-001..005 (request, approval with timeout/reminders, rejection, emergency, extension/cancel/surrender),
CORE-003/004 (outbox notifications, at least once and idempotent), ID-004 (channel identity only through a
verified mapping), SEC-001/003 (channel secrets server-only, no tokens in email), T-29 (emergency cap),
T-05 (extension shares the existing edge). Per-ID status: `docs/requirements.md`.

## Owner decisions applied

- `master` branch; no GitHub remote (nothing created or pushed). River OSS only.
- Hard safety: no real Slack, Jira, SMTP, AWS or GitHub call of any kind. Slack and Jira ran against
  httptest servers, email against a local Mailpit container. Channel secrets (Slack signing secret and bot
  token, Jira webhook secret and API token, SMTP credentials) live only in server configuration and are
  never logged or returned (`GET /admin/config` shows enabled channels and timings only).

## What was built

| Area | Result | Key paths |
|---|---|---|
| Core | Shared submit/decide path for portal and channels (`channels.Core`); approval deadline (`approval_expires_at`) and periodic approval sweep: TIMED_OUT with audit and notification, reminders every `ApprovalReminderEvery` | `internal/api/requests.go`, `internal/api/phase5.go`, `internal/jobs` (approval sweep) |
| Emergency | 3600 s cap and per-beneficiary daily cap in OPA and Go, recounted under the beneficiary lock; emergency templates bound to the requested edge; every refusal audited | `internal/api/requests.go`, `internal/guard`, `policies/leasegate` |
| Extension / cancel / surrender | Extension = new PENDING_APPROVAL request authorized as `extension.create` on the exact verified broker-owned edge; cancel before provisioning; surrender = immediate revoke path | `internal/api/phase5.go` |
| Slack | Slash commands and interactive approvals; signing secret + 5 min timestamp window + replay dedupe; Slack user id bound only through a one-time portal link code (hash stored) or an admin-verified mapping; approvals run the same server-side authz/OPA/Go guard as the portal; reject opens a reason modal | `internal/channels`, `internal/channels/slack` |
| Jira | Webhook intake authenticated by HMAC (`X-Hub-Signature`) with replay dedupe on the signed body digest; actor = the webhook's signed initiating user, mapped to a verified identity (a different reporter is refused); create only, never approve; optional status comments through the outbox | `internal/channels/jira`, `internal/channels/handler.go` |
| Notifications | Outbox fans out per recipient and sink, at least once, delivery id as idempotency key; portal, email, Slack and Jira sinks; email is text/plain with status, short reason and a portal link only | `internal/notify`, `internal/notify/email` |
| Admin / audit | Protected-evidence view, effective config view, notifications, audit filters (actor, action, time range), rejection reasons visible | `internal/api/phase5.go`, `internal/api/admin.go` |
| UI | Catalog, request, approvals, grants (extend/surrender), audit, admin evidence/config, channel link settings; responsive, axe-core checks in tests | `apps/web/src/components/portal`, `apps/web/src/components/admin` |
| Storage | migration 00013 (deadline/reminder columns, pending deadline default + check, extension/template refs, Slack/Jira mappings, link codes, replays, channel audit origins) | `migrations/00013_phase5.sql` |
| Dependencies | dev-only `axe-core` 4.14.0 (MPL-2.0, not bundled); license matrix updated. No new Go modules | `apps/web/package.json`, `docs/license-risk-matrix.md` |

## Spec "done when" evidence (fakes, not real tenants)

| Done-when item | Test |
|---|---|
| Portal request to verified expiry/revocation | `TestPortalLifecycleNotifies` (also checks email via the outbox) |
| Slack request to verified revocation | `TestSlackIntakeToRevoked` |
| Jira request to verified revocation | `TestJiraIntakeToRevoked` |
| Authorized portal and Slack approvals | `TestSlackApprovalSameGuards`, API approval tests |
| Rejections and blocked prerequisites clear | `TestRejectReasonVisible`, `TestSlackRejectOpensModal` |
| Auditor cannot provision via any channel | `TestAuditorCannotProvisionAnyChannel` (API and lifecycle) |
| Emergency cap enforced | `TestEmergencyCaps`, `TestEmergencyCapRace`, `TestEmergencyCapEnforced` |
| Approval timeout | `TestApprovalTimeoutExpiresRequest`, `TestApproveAfterDeadlineRefused` |
| Surrender revokes immediately | `TestSurrenderRevokesImmediately` |
| Slack verification/replay, identity linking | `TestSlackVerify`, `TestSlackVerifyReplayLifecycle`, `TestSlackPortalLinkCodeLifecycle`, `TestChannelAdminVerifiedMappings` |
| Jira never approves, actor binding, replay | `TestJiraNeverApproves`, `TestJiraActorIsInitiatingUser`, `TestVerify` (jira) |
| Email via SMTP capture | `TestEmailMailpit` (`axllent/mailpit:v1.33.1@sha256:aef2aacc...`) |

## Test commands and exit codes

Run once at `0a99d5c` in the `phase-5` worktree (logs not committed):

| Command | Exit |
|---|---|
| `make check-generated` | 0 |
| `make lint` | 0 |
| `make test` | 0 |
| `make test-policy` | 0 |
| `make test-integration` | 2 at `0a99d5c`; 0 at `2325315` (rerun of this target only) |
| `make security` | 0 |
| `make build` | 0 |

The first `test-integration` failure was three `internal/storage/postgres` tests whose fixture inserted a
PENDING_APPROVAL request without a deadline, now refused by the new pending-deadline check (M4 fix); the
fixture was given a deadline in `2325315` and only that target was rerun. `opa test` 59/59.
`dist/leasegate version`: commit `0a99d5c`, policy
`sha256:639333baabf80be2ca2480a60b27ff61fbfe0f55e2ec046bb55e10a091f6f7e7`, `ui=embedded`.
Not run: `test-aws-local`, `test-dex`, `release-proof`, `docs`, `build-chart`.

## External API actions performed

**None real.** Slack and Jira calls went to httptest servers on 127.0.0.1; email went to a throwaway Mailpit
container. Local Docker: digest-pinned `postgres:18.7` and `axllent/mailpit:v1.33.1` (127.0.0.1, random
ports, unique names, removed on exit). Network: Go proxy and npm registry only.

## Codex review

Codex reviewed `master..38c93fd` read-only (findings from source and SQL tracing; tests not run). Verdict
**NO-GO**. Addressed with tests first:

| # | Sev | Finding | Resolution |
|---|---|---|---|
| H1 | HIGH | Jira's editable reporter became the authenticated actor (`handler.go:383`) | FIXED `e095f29`: the actor is the webhook's signed initiating `user.accountId`, resolved through the verified Jira mapping; a reporter different from the initiating user is refused 403 (on-behalf requests go through the portal's admin on-behalf check). Test `TestJiraActorIsInitiatingUser` |
| M1 | MEDIUM | Concurrent emergencies could exceed the OPA cap when the Go cap is higher (`requests.go:231`) | FIXED `0a99d5c`: if the count re-read under the beneficiary lock differs from the count OPA evaluated, the submit is a 409 `CONCURRENT_STATE_CHANGED` and the client resubmits for a fresh decision. Test `TestEmergencyCapRace` |
| M2 | MEDIUM | Approval did not enforce `approval_expires_at` (`requests.go:585`) | FIXED `0a99d5c`: after locking the request, an APPROVE at or past the deadline is a 409 and no approval or grant is written. Test `TestApproveAfterDeadlineRefused` |
| M3 | MEDIUM | Existing pending requests never got a deadline (`00013_phase5.sql:9`) | FIXED `0a99d5c`: migration backfills pending rows with now + 24 h, sets that as the column default, and adds `requests_pending_deadline_check` (pending implies a deadline); reminder query no longer special-cases NULL. Test `TestConstraints` |
| M4 | MEDIUM | Jira replay keyed on the unsigned `X-Atlassian-Webhook-Identifier` (`jira/verify.go:21`) | FIXED `e095f29`: replay dedupe keys on the signed body digest; the header is metadata only (idempotency key). Test `TestVerify` (jira) |

## Codex usage

Usage before the fix pass (`codex-usage.sh`): primary 58.0%, secondary 46.0%. No fix was delegated to Codex
(fixes were small); the only Codex run was the phase review.

## Known limits and tracked backlog (not blocking)

- Jira on-behalf intake is refused rather than routed through an on-behalf authorization; add an explicit
  admin on-behalf mapping for Jira if service desks need it.
- M1 resolution turns a concurrent emergency race into a 409 retry, not a queue.
- Backfilled pending requests get a fixed 24 h deadline at upgrade regardless of the configured timeout.
- Slack/Jira payload shapes are verified against httptest fakes built from the public docs, not live
  payloads.

## Blockers and exit gate

The spec 15 Phase 5 "done when" is proven with fakes only. A real exit gate needs owner-provided: a Slack
workspace and app (signing secret, bot token, slash command and interactivity URLs), a Jira site with a
webhook (shared secret) and an API token for status comments, an SMTP relay with credentials, and written
authorization to send messages through them. Still open from earlier phases: GATE-002..004 (provider
sandboxes), GATE-005 (real Google tenant), repo creation, legal review of BSL.
