# River OSS vs River Pro for LeaseGate

Evidence date: 2026-11-15. River Go `v0.51.2` (OSS), source `github.com/riverqueue/river`.
Spike code: `internal/jobs/`, tests: `tests/integration/river/`. Decision: [ADR-0004](adr/0004-jobs-river-oss.md).

## License

River OSS is **MPL-2.0** (verified: `LICENSE` in the module cache and upstream master starts
"Mozilla Public License Version 2.0"). MPL is file-level copyleft: using River unmodified as a
Go dependency does not impose MPL on LeaseGate's BSL-1.1 code; preserve the notice, and any
*modified* River files stay MPL (we do not modify any). River Pro is a commercial,
subscription product (public pricing page: USD 125/month at the time of writing, plus a
private Go module proxy); LeaseGate must not depend on it without a new decision (spec 6.2).

## Feature table

Doc links are under `https://riverqueue.com`. "Our code" = gap filled in `internal/jobs`.

| Needed feature | River OSS | Pro-only | Our code (this spike) | Docs |
|---|---|---|---|---|
| Transactional enqueue (job + domain row, same tx) | Yes (`InsertTx`) | - | Proven: `TestTransactionalEnqueue` | [transactional-enqueueing](https://riverqueue.com/docs/transactional-enqueueing) |
| Retries, custom backoff | Yes (`MaxAttempts`, `NextRetry`, `ClientRetryPolicy`) | - | `ExpBackoff` (jitter, cap); `TestRetryTransientThenSuccess` (bounded 4s..12s so River's default ~17s policy fails it) | [job-retries](https://riverqueue.com/docs/job-retries) |
| Permanent-failure stop (non-retryable) | Yes (`river.JobCancel`) | - | `ErrPermanent` -> `JobCancel` + reason code `REVOKE_PERMANENT_FAILURE` (state unchanged, so the overdue detector still sees the grant; `BLOCKED` is pre-activation only); `TestPermanentErrorCancels`, `TestPermanentErrorKeepsOverdue` | [cancelling-jobs](https://riverqueue.com/docs/cancelling-jobs) |
| Unique jobs (dedupe duplicate events) | Yes (`UniqueOpts`: args, period, queue, state) | - | `RevokeArgs{grant_id, op}` `river:"unique"`; `TestUniqueDedupe`. Caveat: default states include `completed` (but not `discarded`/`cancelled`, so reconcile skips grants with a discarded job or a permanent-failure reason instead of relying on dedupe); dedupe lasts until the cleaner deletes the row; ticks use a custom state list | [unique-jobs](https://riverqueue.com/docs/unique-jobs) |
| Priority | Yes (1 highest .. 4) | - | Revoke/reconcile use 1; `TestRestartPrioritizesOverdue` | [inserting-and-working-jobs](https://riverqueue.com/docs/inserting-and-working-jobs) |
| Stuck/crashed job rescue | Yes (rescuer, `RescueStuckJobsAfter`; default 1h; interval fixed 30s; runs on leader only) | - | Configure short value; `TestCrashRestartRescue` (SIGKILL) | [maintenance-services](https://riverqueue.com/docs/maintenance-services), [stuck-jobs](https://riverqueue.com/docs/stuck-jobs) |
| Periodic / cron jobs | Yes, but **in-memory, leader-held; schedule resets on restart/election; ticks missed while no leader are lost** | Durable periodic jobs | `RunOnStart` periodic `ReconcileArgs` + startup `Reconcile()` + River-independent SQL detector (`MarkOverdue`, `RunOverdueDetector`) | [periodic-jobs](https://riverqueue.com/docs/periodic-jobs) |
| Durable periodic jobs (persisted next-run) | No | Yes | Replaced by idempotent reconciler over `grants.expires_at` (state is in our table, not the schedule) | [durable-periodic-jobs](https://riverqueue.com/docs/pro/durable-periodic-jobs) |
| Dead-letter queue | No: exhausted jobs become `discarded` rows in `river_job`, deleted by the cleaner after retention (default 7 days) | Yes (separate table, long retention) | `DeadLettered()` SQL count of distinct grants (`jobs_deadlettered`; also sees rescuer-discarded jobs); `DeadLetterHook` (`ErrorHandler`) only on executor-observed last-attempt failures; `TestDeadLetter`, `TestDiscardedNotReenqueued`. Need an export/archive table + alert before retention expiry (TODO Phase 1) | [dead-letter-queue](https://riverqueue.com/docs/pro/dead-letter-queue), [error-handling](https://riverqueue.com/docs/error-handling) |
| Workflows (DAG) | No | Yes | Not needed: grant state machine + `provider_operations` rows own orchestration (spec 8.2/8.3) | [workflows](https://riverqueue.com/docs/pro/workflows) |
| Sequences (strict ordering) | No | Yes | Phase 1 plan, not in the spike: per-assignment-key advisory/row lock (spec 8.3). Spike relies on idempotent provider ops + readback only | [sequences](https://riverqueue.com/docs/pro/sequences) |
| Concurrency limits per provider/partition | Per-queue `MaxWorkers` only | Yes (partitioned global limits) | Spike has only the `default` queue. Phase 1 plan: one queue per provider with `MaxWorkers` (single node) + DB-level lock; global limit across nodes is a gap (single logical instance, CORE-006) | [multiple-queues](https://riverqueue.com/docs/multiple-queues), [concurrency-limits](https://riverqueue.com/docs/pro/concurrency-limits) |
| Encrypted job args | No | Yes | Do not put secrets in args (IDs only); provider credentials never enter jobs | [encrypted-jobs](https://riverqueue.com/docs/pro/encrypted-jobs) |
| Per-queue retention, ephemeral jobs, batching | No (global retention) | Yes | Not required | [per-queue-job-retention](https://riverqueue.com/docs/pro/per-queue-job-retention) |
| Subscriptions / metrics hooks | Yes (`Subscribe`, hooks, OpenTelemetry plugin) | - | `OnDeadLetter` hook | [subscriptions](https://riverqueue.com/docs/subscriptions) |
| Exactly-once provider effect | **No**: at-least-once | No | Idempotent provider ops + readback (T-25 proof: `TestCrashRestartRescue`, 1 write / 1 readback) | [reliable-workers](https://riverqueue.com/docs/reliable-workers) |

Verified OSS/Pro split from the River docs sidebar ("Pro" badge on Batching, Concurrency limits,
Dead letter queue, Durable periodic jobs, Encrypted jobs, Ephemeral jobs, Per-queue job
retention, Sequences, Workflows) and the Pro landing page <https://riverqueue.com/pro>.

## Gaps that remain (OSS)

1. Rescue latency worst case is about 45s: leader election (ElectInterval 5s + 10s TTL padding) plus the
   fixed 30s rescuer tick, regardless of `RescueStuckJobsAfter`. One run observed 19.3s kill-to-complete with
   a 3s threshold (the test only asserts a 90s ceiling). Rescuer only runs on the leader.
2. Periodic jobs are not durable; the SQL detector and startup reconcile are the safety net.
3. No DLQ: `discarded` rows are cleaned after retention; export them before that.
4. No global per-provider concurrency limit across nodes.
5. Jobs are never exactly-once; provider adapters must be idempotent.
