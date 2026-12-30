---
title: "Discovery status"
weight: 8
---

## When to use

A scope's resources are missing or stale (grants fail closed with `EVIDENCE_STALE` or `OWNERSHIP_UNKNOWN`),
`leasegate doctor` prints `WARN discovery: ...`, or one of these alerts fires:

- `LeaseGateScopeNeverDiscovered`: `leasegate_scope_discovery_last_success_timestamp_seconds == 0` for 2h. The scope
  is approved but has never completed a full discovery pass.
- `LeaseGateScopeDiscoveryStale`: the last completed full pass is more than 2h old.
- `LeaseGateScopeDiscoveryFailing`: `leasegate_scope_discovery_failing == 1` for 30m. The last discovery chunk of the
  scope failed and the retries keep failing.

The metrics are exported by the worker, one series per approved scope (labels `provider`, `scope`), computed from
the database on every scrape.

## How discovery runs

Every `LEASEGATE_JOBS_RECONCILE_EVERY` the worker's `discover_scope` tick records GitHub App installations, then
enqueues one `discover_one_scope` job per approved scope. A scope already queued or running is not enqueued again,
so scopes run, fail and retry independently.

A scope job reads the provider in chunks: one listing page plus the reads for each item on it (IAM users, groups,
roles or policies; EKS access entries; GitHub repositories or teams). Each chunk is committed in its own
transaction together with the scope's cursor. When a chunk ends after the discovery budget
(`LEASEGATE_JOBS_DISCOVERY_BUDGET`), the job checkpoints and continues in a new run straight away, so a large
account never runs into the job timeout. A full pass reads every chunk to the end. A change of the scope's protect
tag while a pass is running throws away the chunk in flight and restarts the pass from the beginning. A resource
that is no longer discovered keeps its old `observed_at`: its evidence goes stale and grants on it fail closed.

## Preconditions

Have read-only SQL access and the worker logs. Provider read credentials stay with the worker; do not copy them.

## Steps

1. List the status of every approved scope:

   ```sql
   BEGIN READ ONLY;
   SELECT s.provider, s.scope_key, d.cursor <> '' AS pass_in_progress, d.last_pass_started_at,
          d.last_pass_completed_at, d.last_error, d.last_error_at
   FROM approved_provider_scopes s LEFT JOIN scope_discovery d ON d.scope_id = s.id
   WHERE s.status = 'approved'
   ORDER BY s.provider, s.scope_key;
   COMMIT;
   ```

   No `scope_discovery` row means discovery has not touched the scope yet. A non-empty `last_error` is the error of
   the last chunk; it is cleared when a chunk succeeds.
2. Check the scope's job in the River tables:

   ```sql
   BEGIN READ ONLY;
   SELECT id, state, attempt, scheduled_at, metadata->>'snoozes' AS snoozes, errors[array_length(errors, 1)] AS last_error
   FROM river_job
   WHERE kind = 'discover_one_scope'
   ORDER BY id DESC
   LIMIT 20;
   COMMIT;
   ```

   Snoozes are normal: each one is a checkpoint at the discovery budget. Several errors per job mean the provider
   read keeps failing.
3. Act on the error:
   - No provider registered: the scope's adapter is not enabled on the worker. Enable it or revoke the scope (the
     drift scan also reports it as `SCOPE_NOT_INSPECTED`).
   - Access denied or another permanent provider error: fix the worker's read permissions. A permanent error also
     restarts the pass, so the next attempt starts from the first chunk.
   - Timeouts or throttling: the provider is slow or rate limited. Retries back off on their own. If single chunks
     keep hitting the job timeout, lower `LEASEGATE_JOBS_DISCOVERY_BUDGET` so the chunk in flight has more room.
   - Protect tag changed: expected right after a change to the scopes file. The pass restarts on its own.
4. A pass in progress keeps going; nothing needs to be re-enqueued by hand. The next tick enqueues a scope whose job
   was discarded.

## Tuning

| Setting | Default | Effect |
| --- | --- | --- |
| `LEASEGATE_JOBS_DISCOVERY_BUDGET` | 2/3 of the job timeout (`40s`) | How long a scope job reads chunks before it checkpoints. Must be below `LEASEGATE_JOBS_JOB_TIMEOUT`, leaving room for the chunk in flight. |
| `LEASEGATE_JOBS_JOB_TIMEOUT` | `1m` | Global River job timeout, also for revocations. Do not raise it for discovery: it must stay below `LEASEGATE_JOBS_RESCUE_AFTER`, which delays crash recovery of a revoke. |
| `LEASEGATE_JOBS_RECONCILE_EVERY` | `1m` | Discovery tick interval. A scope whose pass takes longer just keeps one job running. |
| Alert windows | 2h, 5m, 30m | In `deploy/prometheus/rules.yaml` (and the chart copy). Raise the 2h threshold for scopes whose first pass is known to take longer. |

Chunk sizes are fixed per adapter: 20 IAM items, 10 EKS access entries, 20 GitHub repositories or teams per chunk
(`DiscoverPageSize` in each adapter).

## Verify

The scope's `last_pass_completed_at` is recent, `last_error` is NULL, the alerts resolve and `leasegate doctor` prints
`PASS discovery`. `TestDiscoverFanOut`, `TestDiscoverScopeCheckpoints` and `TestDiscoverRestartsAfterProtectTagChange`
(`internal/jobs/discover_integration_test.go`) cover this behavior.

## What NOT to do

Do not edit `scope_discovery` or `protected_resources` by hand to silence an alert, and do not raise the guard
evidence TTL to hide stale discovery: stale evidence must fail closed.
