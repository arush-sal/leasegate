---
title: "Provider outage"
weight: 3
---

## When to use

Provider reads or writes time out, throttle or return errors; revocations remain unverified.

## Preconditions

Identify the provider, approved scopes and affected grants. Have provider status/read access and access to worker logs,
metrics and the dead-letter archive. Never paste provider credentials into incident records.

## Steps

1. Check local dependencies first:

   ```sh
   leasegate doctor
   ```

   Doctor is not a comprehensive provider health probe. Inspect redacted provider errors and affected operation IDs.
2. Leave bounded retry handling intact. `internal/jobs/jobs.go` uses exponential backoff (5s base, 10m cap before
   +/-20% jitter); finite River attempts lead to dead letters. Permanent/guard/ownership/evidence holds need an operator,
   as listed in `internal/jobs/reconcile.go`. A successful revoke response still requires absent-edge readback.
3. Triage `LeaseGateRevocationOverdue` (critical, `leasegate_revocation_overdue > 0`) immediately.
   `LeaseGateGrantsAtRisk` warns for 2m when grants are expired but not yet overdue (inside `LEASEGATE_JOBS_GRACE`),
   i.e. before the deadline. `REVOKE_OVERDUE` preserves unresolved exposure, never false success. Check
   `LeaseGateJobsDeadLettered` (`leasegate_jobs_deadlettered > 0`) and
   `LeaseGateOPADecisionErrors` (`increase(leasegate_opa_decision_errors[10m]) > 0`) separately.
4. Check delivery health: `LeaseGateOutboxBacklog` (`leasegate_outbox_pending > 100` for 15m) and
   `LeaseGateNotificationFailures` (`delta(leasegate_notifications_failed[30m]) > 0`, a gauge counting FAILED rows in
   `notification_deliveries`). Both are SQL-backed gauges describing database state.
   Use an independent incident channel when broker notifications fail.
5. After provider recovery, run:

   ```sh
   leasegate reconcile --read-only
   ```

   Review holds and dead letters before using the supported admin retry/revoke action with a reason. If exposure cannot
   wait, use the emergency revocation procedure. Read-only reconcile never retries jobs or repairs provider state.

## Verify

Readback proves removals; overdue and expired-unrevoked counts fall for the right grants. Inspect discarded jobs before
re-enqueueing. `make test-alerts` checks and tests
`deploy/prometheus/rules.yaml`, copied from `deploy/helm/leasegate/files/prometheus-rules.yaml`.
`TestReadbackStillPresent`, `TestReadbackNeverClearsDeadLetter` and `TestPermanentRevokeError` in
`tests/integration/river/river_test.go` cover failure behavior.

## Evidence to keep

Provider error class/request IDs, incident interval, grant/operation IDs, alert history, readbacks and operator decisions.

## What NOT to do

Do not mark a grant REVOKED by SQL, bypass the guard, widen IAM permissions to suppress errors, blindly replay dead
letters, or interpret notification failure as proof that revocation failed or succeeded.
