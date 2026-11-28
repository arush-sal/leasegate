---
title: "PostgreSQL PITR and backup restore"
weight: 1
---

## When to use

Recover after database loss, corruption or an incorrect write. Restore to isolated staging first; managed PostgreSQL
PITR is preferred because a dump alone cannot recover changes after its snapshot.

## Preconditions

Choose a recovery timestamp and matching release/configuration. Isolate staging from production provider writes and
notification destinations. Have an EMPTY destination database, protected backup storage and operator credentials.
There is no verified API read-only switch; keep the API down. Suspend automation that would reset replica counts.

## Steps

1. Stop writers in the target environment and confirm no other worker or API can reach the restored database:

   ```sh
   kubectl -n leasegate scale deployment/leasegate-worker --replicas=0
   kubectl -n leasegate scale deployment/leasegate-api --replicas=0
   ```

2. Use the managed database's PITR procedure to create an isolated staging database at the chosen time. Managed-service
   commands are installation-specific and not supplied here. For self-managed PostgreSQL use the repository
   scripts; `DATABASE_URL`, `OUT_FILE` and `IN_FILE` below are placeholders, not literal credentials:

   ```text
   scripts/backup.sh DATABASE_URL OUT_FILE
   scripts/restore.sh IN_FILE DATABASE_URL
   ```

   Backup uses `pg_dump --format=custom`, local `pg_dump` or the digest-pinned PostgreSQL Docker image. Restore refuses
   a non-empty database and uses `pg_restore --exit-on-error --no-owner --single-transaction`. Keep the password out
   of the URL (it would appear in process arguments): export `PGPASSWORD` (the scripts forward it by name to the
   container) or use `~/.pgpass`. The dump is written mode 0600. Protect dumps as sensitive data.

3. Point the operator process at staging using protected configuration. Inspect before applying migrations:

   ```sh
   leasegate version
   leasegate migrate status
   leasegate doctor
   ```

   Doctor requires migrations at head. If behind, review the release's migrations and run `leasegate migrate` only after
   compatibility approval; repeat status and doctor. Verify the audit chain through your established audit verification
   process; this repository does not document a dedicated chain-verification CLI here.

4. With worker replicas still zero and API down, run:

   ```sh
   leasegate reconcile --read-only
   ```

   This reads every approved scope, records drift events and prints active, expired-unrevoked, `REVOKE_OVERDUE` and open
   drift counts. It never calls Apply/Revoke or enqueues jobs; it DOES write review evidence to the restored database.
   Exit 1 means error, including any approved scope whose provider adapter is not enabled in this environment (named in
   the output with `scopes_skipped`). Resolve missing provider access rather than accepting incomplete counts.

5. Review drift and overdue grants against current provider state: database recovery does not rewind provider access.
   Obtain an explicit decision for ambiguous edges using the emergency revocation and drift procedures. After approval,
   re-enable workers first, observe expiry/revocation, then enable API writes. Example for an installation previously at
   one replica each (use the recorded counts):

   ```sh
   kubectl -n leasegate scale deployment/leasegate-worker --replicas=1
   kubectl -n leasegate scale deployment/leasegate-api --replicas=1
   ```

## Verify

Doctor passes, migrations are at head, read-only reconcile succeeds, and every overdue/drift finding has a disposition
before writes resume. `make test-backup` is the proof gate: seeded Postgres backup/restore to a fresh
container, doctor, migrations at head, mock read-only reconcile with zero Apply/Revoke calls, and equal table data.
It also proves self-managed point-in-time recovery on PostgreSQL 18.7 containers: the source runs with
`archive_mode=on` and an `archive_command` that copies each completed WAL segment to an archive volume, `pg_basebackup
-X stream` takes the base backup, one write lands before and an incorrect write after the chosen target, and a fresh
server starts on the base backup with `recovery.signal`, `restore_command = 'cp /wal/%f %p'`,
`recovery_target_time = '<target>'` and `recovery_target_action = promote`. The test requires the log line
`recovery stopping before commit`, the before-target write present and the after-target write absent, every table equal
to the source as of the target, then doctor, migrations at head and the mock read-only reconcile with zero
Apply/Revoke calls. It proves the self-managed flow, not a managed provider's PITR retention or production recovery time.

## Evidence to keep

Recovery timestamp, backup checksum, release and policy digest, migration status, check outputs, reviewed grant/drift
IDs, replica counts and authorization to resume. Store dumps separately under restricted access.

## What NOT to do

Do not restore over a non-empty database, attach staging workers to production, treat read-only reconcile as repair,
or resume writes before reviewing access created after the recovery point.
