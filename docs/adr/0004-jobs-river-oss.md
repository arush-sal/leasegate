# ADR-0004: Background jobs on River OSS + PostgreSQL

- Status: Accepted (owner, 2026-11-29) (was Proposed: Phase 0 spike passed; owner approval pending)
- Requirements: CORE-005, CORE-006, CORE-007, OPS-001, spec S8, T-24, T-25, T-26
- Evidence: `docs/river-oss-vs-pro.md`, `tests/integration/river/`, `tests/integration/lifecycle/`, `internal/jobs/`
- Phase 1 update (W3): the spike is replaced by the orchestration on the real schema; see "Phase 1" below.

## Decision

Adopt **River OSS** (MPL-2.0, `github.com/riverqueue/river` v0.51.2 with `riverpgxv5`, pgx v5)
as the job runner. Do **not** depend on River Pro. Fill the gaps with LeaseGate code:

1. **Transactional enqueue**: `InsertTx` in the same pgx tx as the domain/outbox row.
2. **Retry policy**: transient errors return normally (River retries with our `NextRetry`
   exponential backoff + jitter); errors wrapping `ErrPermanent` (auth denied, protected
   resource, missing prerequisite, policy error) become `river.JobCancel` plus reason code `REVOKE_PERMANENT_FAILURE` on the grant. State is never moved out of the overdue detector's view (no `BLOCKED` on revoke paths; spec 8.2: reason codes, not states). Reconcile does not re-enqueue such grants or grants with a `discarded` revoke job; they stay `REVOKE_OVERDUE` until an operator acts.
3. **Dedupe**: `RevokeArgs{grant_id, op}` unique by args; provider calls must also be idempotent
   with readback (River is at-least-once).
4. **Expiry source of truth is the `grants.expires_at` column**, never a River schedule. A
   River periodic reconciler (leader-elected, in-memory, `RunOnStart`) calls the same
   idempotent `Reconcile()` that also runs on process startup; it enqueues priority-1 revoke jobs.
5. **Overdue detector is pure SQL** (`expires_at + grace`) and runs independently of River
   (`RunOverdueDetector`, errors surfaced via `onError`), so `REVOKE_OVERDUE` and its alert still fire if the queue or
   leader is stalled (spec 6.2, 14.1).
6. **Dead letters**: `discarded` rows counted by SQL for `jobs_deadlettered`, plus an
   `ErrorHandler` hook on the final attempt (hook misses rescuer-discarded jobs; the SQL count is authoritative). Phase 1 must add an archive table/alert before
   River's cleaner deletes discarded rows (retention default 7 days, verified `DiscardedJobRetentionPeriodDefault`).
7. Config for production: `JobTimeout` below `RescueStuckJobsAfter`; both well above the longest
   provider call but short enough for the 5-minute target (see timings below).
8. **Guarded, verified revoke** (`RevokeWorker.Work`): reads the grant's `edge_key` and
   `resource_keys` server-side, then calls `guard.AuthorizeOwnedRevocation` (the narrow Go
   path, no OPA, T-24) before any provider call. A deny (Terraform-protected, unknown or stale
   evidence, not a proven broker-owned removable edge, missing keys, or no guard configured)
   makes no provider call, records reason `REVOKE_GUARD_DENIED`, leaves state alone (still
   detector-visible; never `BLOCKED` or `REVOKED`) and cancels the job; reconcile does not
   re-enqueue it. After `Provider.Revoke` returns nil the worker calls
   `Provider.VerifyRevoke(edgeKey) (absent bool, err)` (spec 9.1 readback): only `absent=true`
   sets `REVOKED` (CORE-005). Still present returns retryable `ErrStillPresent`; a readback
   error is retried too; after `MaxAttempts` the job is `discarded` and the grant stays
   detector-visible (T-26). Ownership store errors also deny (fail closed).

## Phase 1: provision flow, revoke flow, dead-letter archive

Jobs (`internal/jobs/args.go`): `provision_grant` (priority 2), `revoke_grant` (priority 1, unique by
`grant_id, op`), `recover_operation` (priority 1), `reconcile` and `discover_scope` (periodic, `RunOnStart`).
Every step re-reads the grant, holds no transaction across a provider call, and commits
`TransitionGrant` + `audit.Append` + `audit.Emit` in one short transaction that takes
`pg_advisory_xact_lock(hashtext(edge_key))`; the `provider_operations` row (INTENT -> SENT -> CONFIRMED |
NOT_APPLIED) is the lease. Provider readback comes first on every retry, so at-least-once delivery never
repeats a mutation (T-25).

**Provision**: PLANNED -> PREFLIGHT -> `Inspect`. A present edge that is not an exact broker-owned
`PRESENT_VERIFIED` edge is recorded `OBSERVED` (never owned, never removable) and the grant is BLOCKED
`ALREADY_HAS_ACCESS` (T-04); an exact broker-owned edge is shared (reference added under the assignment lock,
PREFLIGHT -> VERIFYING, T-05). Otherwise `guard.Check` (fresh discovery-tag/selection evidence, ADR-0012) and
then the provision policy check (`jobs.Authorizer`, W1's `AuthorizeProvision`; nil = DENY_POLICY_ERROR, T-24)
must pass; the decision is recorded and the APPLY op INTENT plus PROVISIONING commit together. Apply is
preceded by readback and a second `guard.Check` (TF-001). INVITED waits (River snooze) for acceptance; the
clock starts only at a verified readback (VERIFYING -> ACTIVE sets `activated_at`, T-13). A readback that
never verifies within `VerifyTimeout` is held with `VERIFY_TIMEOUT` and an alert, never ACTIVE. Holds before
ACTIVE (`VERIFY_TIMEOUT`, provision-side `AMBIGUOUS_OWNERSHIP`) alert once per hold on `grant.at_risk`, not
`revoke.overdue`: access may exist with no expiry clock, but nothing is overdue for revocation.

**Revoke**: release this grant's reference under the assignment lock; other ACTIVE references => RELEASED
`RELEASED_SHARED` (naming PROPOSED). Last reference => assignment REVOKING, REVOKE op INTENT,
`guard.AuthorizeOwnedRevocation` (no OPA, T-24), readback, `Revoke`, VERIFY_REVOKE, `VerifyRevoke`: absent =>
REVOKED, still present => back to REVOKING and a retryable `ErrStillPresent` (T-26). Readback attributes
that differ from the recorded post-state => REVOKE_OVERDUE `AMBIGUOUS_OWNERSHIP`, assignment AMBIGUOUS, open
drift event, alert, no delete (Round 38, owner-confirmed 2026-11-29, T-32). Holds (reason only, state stays
detector-visible, job cancelled, alert on `revoke.overdue`): `REVOKE_GUARD_DENIED`, `EVIDENCE_STALE` (owner
decision: stale evidence holds revokes too), `REVOKE_PERMANENT_FAILURE`, `AMBIGUOUS_OWNERSHIP`. Reconcile
never re-enqueues held grants or grants with a discarded revoke job; an operator retry does.

**Reconciler** (spec 8.3 order): pure-SQL overdue detector (also a River-independent loop,
`RunOverdueDetector`) -> ACTIVE past `expires_at` to EXPIRED + priority-1 revoke -> INTENT/SENT operations
older than `JobTimeout` to `recover_operation` (readback first) -> invites past their deadline rolled back ->
dead-letter sweep. An hourly `janitor` periodic job (same leader-elected periodic set) deletes expired idempotency keys.

**Dead letters**: `DeadLetterHook` archives the final non-cancel attempt to `job_dead_letters`; the
reconciler's SQL sweep copies every `discarded` `river_job` row (`ON CONFLICT DO NOTHING`), so rows the
rescuer discards are archived too before River's cleaner (`DiscardedJobRetentionPeriod` =
`LEASEGATE_JOBS_DISCARDED_RETENTION`, default 30 days) deletes them.

**Outbox dispatcher**: `FOR UPDATE SKIP LOCKED` claim with a lease, delivery and DELIVERED mark in one tx
only while the lease is still ours, exponential backoff, FAILED after `MaxAttempts`. Phase 1 sinks: portal
(`notification_deliveries` for requester and beneficiary of the keyed grant/request) and the log. Message key
= the grant or request ID.

**Known limits**: `provision_grant` is unique including completed jobs, so an admin retry (BLOCKED -> PREFLIGHT)
must insert with its own unique options (W1/Phase 5); a pending provider invitation is not cancelled on
rollback (GitHub adapter, Phase 4); the worker binary has no provision authorizer until W1 wires
`AuthorizeProvision`, so it blocks every new grant (owned revokes still run).

## Evidence (Postgres 18.7, commands in Reproduce below)

- Rollback leaves no job; commit leaves exactly one that later runs.
- SIGKILL of a worker process after the remote write: new client completes the job; provider saw
  one write and one readback (no duplicate mutation). Kill-to-complete about 19s with rescue threshold 3s.
- Transient x2 then success honours backoff; permanent error: 1 attempt, `cancelled`, grant keeps its state with reason `REVOKE_PERMANENT_FAILURE`.
- 3 duplicate events produce 1 job; completed duplicates also skipped.
- Full restart: overdue grant flagged `REVOKE_OVERDUE` by SQL, revoke job priority 1 runs before an older priority-4 job.
- Exhausted retries: `discarded`, hook fired once, `DeadLettered()` = 1.
- Revoke returns nil but readback shows the edge: 3 attempts, `discarded`, grant never `REVOKED`, detector flags it (T-26).
- Guard deny (TF-protected key, observed non-owned edge, missing edge keys, nil guard): provider `Revoke` never called, job `cancelled`, reason `REVOKE_GUARD_DENIED`, not re-enqueued.

## Consequences / risks

- Phase 1: per-edge advisory locks in short transactions plus versioned conditional transitions serialize
  concurrent jobs on one grant or edge; per-provider queues are still deferred.

- Rescue latency floor (about 15s election + 30s rescuer tick worst case) is acceptable against
  the 5-minute target but must be alerted on; a stuck leader delays rescue, not detection.
- Single logical instance (CORE-006) means no global provider concurrency limit is needed now;
  revisit if multi-node (Pro "concurrency limits" or advisory-lock limiter).
- MPL-2.0: keep River notice in THIRD_PARTY_NOTICES; do not modify River files.
- If gaps 1-6 prove inadequate in Phase 1, fall back to a bespoke `FOR UPDATE SKIP LOCKED` queue (spec 8.3) rather than buying Pro without a new decision.

## Reproduce

```bash
docker run -d --rm --name lg-p0-river-pg -e POSTGRES_PASSWORD=<random> -p 127.0.0.1:55432:5432 \
  postgres:18.7   # digest sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b
LEASEGATE_TEST_DATABASE_URL='postgres://postgres:<password>@127.0.0.1:55432/postgres?sslmode=disable' \
  go test -race -tags integration -count=1 -v ./tests/integration/... ./internal/jobs/...
# or simply: make test-integration
docker stop lg-p0-river-pg   # --rm removes it
```

Measured (this run): kill-to-complete 19.3s (threshold 3s); 2 transient failures with ~2s/~4s backoff
completed in 5.6s; 3 failing attempts to `discarded` 0.57s (10-20ms backoff); client start to
expired grant revoked via periodic reconciler 2.5s.
