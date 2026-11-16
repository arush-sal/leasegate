---
title: "Worker restart during a grant"
weight: 2
---

## When to use

A worker restarts while a grant is creating several provider objects or edges, or must be restarted for maintenance.

## Preconditions

Record the affected grant IDs, release, replica count and provider scope. Preserve database state and provider evidence.
Avoid another restart until recovery finishes unless the worker is unhealthy.

## Steps

1. Inspect the affected operations and references with the read-only SQL in the emergency revocation procedure. Preserve
   before-state, including `provider_operations.outcome` and ownership evidence.
2. Restart the deployment and wait for readiness (installation example):

   ```sh
   kubectl -n leasegate rollout restart deployment/leasegate-worker
   kubectl -n leasegate rollout status deployment/leasegate-worker
   ```

3. Allow River rescue and reconciliation to run. `internal/jobs/reconcile.go` (`recoverStale`) schedules readback-first
   recovery for stale `INTENT`/`SENT` operations after the job timeout; held reasons require operator review.
   `internal/jobs/provision.go` persists write markers before calls and checks readback before retrying. Operation leases
   and per-edge serialization prevent concurrent writers. A `SENT` marker alone does not prove that an edge is owned:
   a recorded successful outcome or operation-bound provider creation evidence is required. Ambiguity is held for review,
   rather than adopted or deleted. Shared assignments retain their active `grant_assignment_refs`.
4. Check each operation, assignment and reference again; inspect unresolved holds. Run the non-mutating provider scan:

   ```sh
   leasegate reconcile --read-only
   ```

## Verify

Expected edges are verified once, preexisting edges remain unowned, and released references do not remove an assignment
still needed by another grant. Require `leasegate_orphaned_temporary_resources = 0`; inspect provider state as well as the
metric. A zero metric alone is not proof of complete recovery.

Existing crash evidence: `TestCrashAfterApply` (T-25) and its `TestHelperCrashApply` (`os.Exit`) in
`tests/integration/river/river_test.go`; `TestWorkerProcessKilledMidJob` (real binary, SIGKILL) in
`tests/integration/river/restart_test.go`; `TestCrashBeforeApplyExternalEdgeNotAdopted` and `TestApplyResultLost` in
`tests/integration/river/applyowner_test.go`; `TestRecoveryClaimsOperation` in
`tests/integration/river/ownership_test.go`. These cover recovery/ownership boundaries; a dedicated crash at every
multi-operation provider boundary was not verified (test coverage gap).

## Evidence to keep

Restart time, operation/grant/assignment IDs, before/after SQL, provider request IDs, worker logs with secrets removed,
readback results and orphan metric observations.

## What NOT to do

Do not clear operation markers, manufacture ownership, delete River rows, or replay raw provider writes to force progress.
