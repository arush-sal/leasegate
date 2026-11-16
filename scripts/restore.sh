#!/usr/bin/env bash
# Restore a scripts/backup.sh dump into an EMPTY database (refuses one that already has tables).
# Usage: scripts/restore.sh IN_FILE DATABASE_URL
# Single transaction, stops on the first error. Afterwards: leasegate doctor, then leasegate reconcile --read-only
# with the worker stopped (docs/content/docs/runbooks/pitr-restore.md). PGPASSWORD is forwarded by name, as in backup.sh.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 IN_FILE DATABASE_URL" >&2; exit 2; }
in=$1 url=$2
image=${LEASEGATE_PG_IMAGE:-postgres:18.7@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b}
pg() { if command -v "$1" >/dev/null; then "$@"; else docker run --rm -i --network host -e PGPASSWORD "$image" "$@"; fi; }
[ -s "$in" ] || { echo "restore: $in is missing or empty" >&2; exit 1; }
n="$(pg psql --dbname="$url" -tAX -v ON_ERROR_STOP=1 -c \
  "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')" </dev/null)"
[ "$n" = 0 ] || { echo "restore: target database has $n tables; restore only into an empty database" >&2; exit 1; }
pg pg_restore --exit-on-error --single-transaction --no-owner --no-privileges --dbname="$url" <"$in"
echo "restored $in"
