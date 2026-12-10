---
title: "Release rollback"
weight: 5
---

## When to use

A release causes an operational regression and a previous signed release is known to be compatible with current data.

## Preconditions

Identify the exact prior image/chart digests and Helm revision. Have a backup and a migration compatibility review.
Follow [Release verification]({{< relref "../release-verification.md" >}}) before running the old binary or chart.
Only pre-release candidates (`v0.1.0-rc.*`) exist so far; verify the specific artifact and do not assume a signed production-grade release.

## Steps

1. Contain writes with worker replicas zero and API down as in the restore procedure. Save deployment settings and
   database migration status:

   ```sh
   leasegate migrate status
   leasegate version
   ```

2. Check goose migrations in `migrations/` against the prior binary. Ordinary rollout must use expand/contract and avoid
   destructive drops; this is an operating requirement, not a claim that all historical migrations are reversible.
   Helm rollback does not roll back database data or schema. Prefer a forward fix if compatibility is uncertain.
3. Verify the prior artifacts using the release verification page. `make release-proof` creates a
   GoReleaser snapshot, chart package and SPDX SBOMs and signs/verifies checksums with an ephemeral cosign key. It is
   local proof only, not production signing identity or release provenance.
4. Roll back the deployment only after compatibility approval. Operator example (`REVISION` is the reviewed Helm
   revision, not a literal):

   ```text
   helm rollback leasegate REVISION -n leasegate --wait
   ```

   The prior Helm values may restore nonzero replicas. Arrange a maintenance barrier that prevents writers starting
   before validation; if that cannot be guaranteed, do not execute rollback yet.
5. Run the prior binary with target configuration before enabling writers:

   ```sh
   leasegate version
   leasegate doctor
   leasegate reconcile --read-only
   ```

   `cmd/leasegate/main.go` and `cmd/leasegate/doctor.go` check embedded policy digest against the build digest;
   `internal/policy/engine.go` validates bundle schema. Digest equality does not prove cross-release policy/schema
   compatibility. Review changed policy decisions and stored inputs explicitly. If the prior binary lacks read-only
   reconcile, run a compatible diagnostic binary in isolation; do not substitute the mutating worker reconciler.
6. Review drift/overdue, then restore recorded replica counts as in the restore procedure.

## Verify

Prior signature, current schema compatibility, doctor, policy digest/schema checks and representative deny cases all pass.
No silent OPA policy/schema downgrade is acceptable. Watch overdue and orphan metrics after workers resume.

## Evidence to keep

Prior and replacement artifact digests, signature results, Helm revision, migration status, compatibility decision,
policy digest, reconciliation output and resumption approval.

## What NOT to do

Do not run goose down blindly, assume Helm undoes migrations, use an unsigned tag, or bypass digest/schema failures.
