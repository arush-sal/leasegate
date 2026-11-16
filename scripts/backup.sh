#!/usr/bin/env bash
# Logical backup of the LeaseGate database (pg_dump custom format, restorable with scripts/restore.sh).
# Usage: scripts/backup.sh DATABASE_URL OUT_FILE
# Uses pg_dump from PATH, else the digest-pinned postgres image via docker (host network). Keep the password out of
# the URL and process list: export PGPASSWORD (forwarded by name) or use ~/.pgpass. Managed PITR is still preferred;
# this is the self-managed/portable path and what make test-backup proves. The dump is written mode 0600.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 DATABASE_URL OUT_FILE" >&2; exit 2; }
url=$1 out=$2
image=${LEASEGATE_PG_IMAGE:-postgres:18.7@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b}
pg() { if command -v "$1" >/dev/null; then "$@"; else docker run --rm -i --network host -e PGPASSWORD "$image" "$@"; fi; }
umask 077
# Fresh mode-0600 file created with O_EXCL beside the destination (never a predictable, pre-existing or symlinked path),
# then renamed atomically on the same filesystem.
tmp=$(mktemp "$(dirname -- "$out")/.$(basename -- "$out").XXXXXX")
trap 'rm -f "$tmp"' EXIT
pg pg_dump --format=custom --no-owner --no-privileges --dbname="$url" >"$tmp"
# A truncated dump must not look like a backup: list its table of contents before publishing it.
pg pg_restore --list <"$tmp" >/dev/null
mv "$tmp" "$out"
echo "backup written: $out ($(wc -c <"$out") bytes)"
