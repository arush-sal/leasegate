---
title: "Drift review"
weight: 7
---

## When to use

A provider changes out of band, or `LeaseGateDriftOpen` fires (`leasegate_drift_events > 0` for 1h).

`LeaseGateReconcileScopesSkipped` (`leasegate_reconcile_scopes_skipped > 0` for 10m) means the worker's periodic scan
could not read an approved scope because its provider adapter is not enabled on the worker. Each such scope is also an
OPEN drift event of kind `SCOPE_NOT_INSPECTED` (`edge_key` = the scope key). Enable the adapter (or revoke the scope),
confirm the gauge returns to 0, then review the event like any other finding.

## Preconditions

Have audit-read access and an admin reviewer for disposition. Preserve provider read access and incident/change evidence.
Do not confuse a missing edge with permission failure while reading it.

## Steps

1. Refresh findings without provider mutations:

   ```sh
   leasegate reconcile --read-only
   ```

   `internal/jobs/reconcile.go` (`ProviderDrift`) reads approved scopes and records `drift_events` with
   `review_status = 'OPEN'`, deduplicating an already open edge/kind. Errors require investigation; the CLI exits 1.
2. Inspect the review queue in an authenticated SQL console:

   ```sql
   BEGIN READ ONLY;
   SELECT id, provider, edge_key, kind, expected, observed,
          first_observed_at, last_observed_at, review_status
   FROM drift_events
   WHERE review_status = 'OPEN'
   ORDER BY first_observed_at;
   COMMIT;
   ```

3. Compare expected/observed state with a fresh native read and authorized change records. Determine whether this was
   intentional, a provider read lag, an unauthorized change or stale evidence. Escalate unexplained added privilege.
4. Use the authenticated admin drift review workflow to mark REVIEWED or RESOLVED with a resolution. Implemented routes
   in `internal/api/api.go` are `GET /api/v1/admin/drift-events` and
   `POST /api/v1/admin/drift-events/{id}/review`; writes require admin authority and CSRF protection.
   The current web queue (`apps/web/src/components/admin/DriftEvents.tsx`) filters to GitHub; use the API or read-only
   SQL to inspect other providers. No generic repair command is documented.
5. If a provider change is needed, use a separately authorized scoped operation, then repeat readback and the scan.
   Reviewing a finding never repairs provider state automatically.

## Verify

Every finding has an owner and evidence-backed disposition. The audit trail remains intact; review does not erase events.
`TestAWSProviderDrift` (`internal/jobs/awsiam_integration_test.go`), `TestEKSDrift`
(`internal/jobs/eks_integration_test.go`) and `TestGitHubDriftReview`
(`internal/api/github_integration_test.go`) cover discovery/review behavior.

## Evidence to keep

Drift ID, expected/observed snapshots, native read timestamp, reviewer, resolution and linked change/incident record.

## What NOT to do

Do not auto-repair, delete drift rows, mark RESOLVED merely to silence an alert, or reset evidence to hide an unauthorized
change. The read-only scan writes review events; it is not a database read-only transaction.
