#!/usr/bin/env bash
# make test-backup: seeded PostgreSQL -> scripts/backup.sh -> scripts/restore.sh into a fresh PostgreSQL ->
# leasegate doctor passes -> migrations at head -> leasegate reconcile --read-only makes no provider writes (mock
# provider call counters) -> every table's data equals the source. Then point-in-time recovery: the source archives
# WAL, pg_basebackup takes a base backup, a write lands before and an incorrect write after the recovery target, and a
# fresh PostgreSQL recovers base + archived WAL to recovery_target_time -> the before-write is there, the after-write
# is not, every table equals the source as of the target -> doctor -> migrations at head -> read-only reconcile.
# Throwaway containers and volumes, 127.0.0.1 random ports, random passwords, unique names; everything is removed on
# exit. Requires docker, jq, python3.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
id="leasegate-bk-$$-$RANDOM"
tmp="$(mktemp -d)"
oidc_pid=
cleanup() {
  docker rm -f "$id-src" "$id-dst" "$id-pitr" >/dev/null 2>&1 || true
  docker volume rm "$id-wal" "$id-base" >/dev/null 2>&1 || true
  [ -z "$oidc_pid" ] || kill "$oidc_pid" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
pw="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
export PGPASSWORD="$pw" # forwarded by name to the pg tools; never in a URL or argv
declare -A url
# The source archives every completed WAL segment to a volume shared with the PITR restore (no overwrite: cp -n fails
# only if a different file already exists, which archive_command must report).
docker run -d --name "$id-src" -e POSTGRES_PASSWORD="$pw" -p 127.0.0.1::5432 -v "$id-wal:/wal" -v "$id-base:/base" "$image" \
  -c archive_mode=on -c 'archive_command=test ! -f /wal/%f && cp %p /wal/%f' >/dev/null
docker exec -u root "$id-src" chown postgres:postgres /wal /base
docker run -d --name "$id-dst" -e POSTGRES_PASSWORD="$pw" -p 127.0.0.1::5432 "$image" >/dev/null
for c in src dst; do
  port="$(docker port "$id-$c" 5432/tcp | head -1 | sed 's/.*://')"
  url[$c]="postgres://postgres@127.0.0.1:$port/postgres?sslmode=disable"
  for _ in $(seq 1 60); do
    docker exec -e PGPASSWORD "$id-$c" psql -h 127.0.0.1 -U postgres -tAc 'select 1' >/dev/null 2>&1 && break
    sleep 1
  done
done
psqlc() { local c=$1; shift; docker exec -i -e PGPASSWORD "$id-$c" psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -qtAX "$@"; }

echo "== build"
go build -o "$tmp/leasegate" ./cmd/leasegate

# Static OIDC discovery for doctor (no Dex needed: doctor only checks discovery).
oport="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
mkdir -p "$tmp/oidc/.well-known"
printf '{"issuer":"http://127.0.0.1:%s"}' "$oport" >"$tmp/oidc/.well-known/openid-configuration"
python3 -m http.server --bind 127.0.0.1 --directory "$tmp/oidc" "$oport" >/dev/null 2>&1 &
oidc_pid=$!
export LEASEGATE_ENV=dev LEASEGATE_PROVIDERS_MODE=mock LEASEGATE_PUBLIC_URL=http://127.0.0.1:8080
export LEASEGATE_OIDC_ISSUER="http://127.0.0.1:$oport" LEASEGATE_DIRECTORY_MODE=static
export LEASEGATE_DIRECTORY_STATIC_FILE="$PWD/tests/fixtures/dev/groups.json"
export LEASEGATE_PROVIDERS_MOCK_STATE_PATH="$tmp/mock.json" LEASEGATE_LOG_LEVEL=warn
# libpq reads PGPASSWORD for the app too.
lg() { LEASEGATE_DATABASE_URL="${url[$1]}" "$tmp/leasegate" "${@:2}"; }

echo "== seed source"
lg src migrate >/dev/null
psqlc src <tests/fixtures/dev/seed.sql
psqlc src <tests/backup/seed.sql
[ "$(psqlc src -c "SELECT count(*) FROM grants WHERE edge_key LIKE 'bk:%'")" = 4 ]

echo "== backup / restore"
scripts/backup.sh "${url[src]}" "$tmp/leasegate.dump"
[ "$(stat -c %a "$tmp/leasegate.dump")" = 600 ] || { echo "dump is not mode 0600" >&2; exit 1; }
scripts/restore.sh "$tmp/leasegate.dump" "${url[dst]}"
if scripts/restore.sh "$tmp/leasegate.dump" "${url[dst]}" 2>/dev/null; then echo "restore into a non-empty DB must refuse" >&2; exit 1; fi

echo "== doctor + migrations on the restored database"
lg dst doctor
lg dst migrate status | tee "$tmp/status"
grep -q "at head" "$tmp/status"

echo "== read-only reconcile"
lg dst reconcile --read-only | tee "$tmp/reconcile"
grep -q "expired_unrevoked=2 revoke_overdue=1" "$tmp/reconcile"
jq -e '(.calls.Reconcile // 0) >= 1 and (.calls.Apply // 0) == 0 and (.calls.Revoke // 0) == 0 and (.calls.CancelInvitation // 0) == 0' \
  "$tmp/mock.json" >/dev/null || { echo "provider calls: $(jq -c .calls "$tmp/mock.json")" >&2; exit 1; }
[ "$(psqlc dst -c 'SELECT count(*) FROM river_job')" = 0 ] || { echo "read-only reconcile enqueued jobs" >&2; exit 1; }

echo "== data equal"
checksum='SELECT string_agg(t || '"' '"' || (xpath('"'/row/c/text()'"', query_to_xml(format(
  '"'SELECT md5(coalesce(string_agg(x::text, %L ORDER BY x::text), %L)) AS c FROM %s x'"', '"'|'"', '"''"', t), false, true, '"''"')))[1]::text, E'"'\n'"' ORDER BY t)
  FROM (SELECT format('"'%I.%I'"', schemaname, tablename) t FROM pg_tables WHERE schemaname NOT IN ('"'pg_catalog'"', '"'information_schema'"')) s'
psqlc src -c "$checksum" >"$tmp/src.sum"
psqlc dst -c "$checksum" >"$tmp/dst.sum"
diff "$tmp/src.sum" "$tmp/dst.sum"
echo "dump restore: $(wc -l <"$tmp/src.sum") tables equal"

echo "== PITR: base backup, then a write before and an incorrect write after the recovery target"
docker exec -u postgres -e PGPASSWORD "$id-src" pg_basebackup -h 127.0.0.1 -U postgres -D /base/data -X stream -c fast
psqlc src -c "INSERT INTO drift_events (provider, edge_key, kind) VALUES ('mock', 'pitr:before-target', 'PITR_MARK')"
psqlc src -c "$checksum" >"$tmp/target.sum"
target="$(psqlc src -c "SELECT clock_timestamp()")"
sleep 1 # commits after the target must have a strictly later timestamp
psqlc src -c "INSERT INTO drift_events (provider, edge_key, kind) VALUES ('mock', 'pitr:after-target', 'PITR_MARK');
  UPDATE outbox SET payload = '{\"n\": 666}' WHERE topic = 'backup.test'"
seg="$(psqlc src -c "SELECT pg_walfile_name(pg_switch_wal())")"
for _ in $(seq 1 60); do docker exec "$id-src" test -f "/wal/$seg" && break; sleep 1; done
docker exec "$id-src" test -f "/wal/$seg" || { echo "WAL segment $seg was not archived" >&2; exit 1; }
docker exec -u postgres "$id-src" touch /base/data/recovery.signal

echo "== PITR: recover base backup + archived WAL to $target"
docker run -d --name "$id-pitr" -e PGDATA=/base/data -p 127.0.0.1::5432 -v "$id-base:/base" -v "$id-wal:/wal:ro" "$image" \
  -c 'restore_command=cp /wal/%f %p' -c "recovery_target_time=$target" -c recovery_target_action=promote >/dev/null
pport="$(docker port "$id-pitr" 5432/tcp | head -1 | sed 's/.*://')"
url[pitr]="postgres://postgres@127.0.0.1:$pport/postgres?sslmode=disable"
for _ in $(seq 1 120); do
  [ "$(psqlc pitr -c 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ] && break
  sleep 1
done
[ "$(psqlc pitr -c 'SELECT pg_is_in_recovery()')" = f ] || { docker logs "$id-pitr" 2>&1 | tail -20; exit 1; }
docker logs "$id-pitr" 2>&1 | grep -q 'recovery stopping before commit' || { echo "recovery did not stop at the target" >&2; docker logs "$id-pitr" 2>&1 | tail -20; exit 1; }
[ "$(psqlc pitr -c "SELECT string_agg(edge_key, ',' ORDER BY edge_key) FROM drift_events WHERE kind = 'PITR_MARK'")" = pitr:before-target ] \
  || { echo "PITR did not stop at the target" >&2; exit 1; }
psqlc pitr -c "$checksum" >"$tmp/pitr.sum"
diff "$tmp/target.sum" "$tmp/pitr.sum"

echo "== PITR: doctor + migrations + read-only reconcile"
lg pitr doctor
lg pitr migrate status | grep -q "at head"
LEASEGATE_PROVIDERS_MOCK_STATE_PATH="$tmp/mock-pitr.json" lg pitr reconcile --read-only | tee "$tmp/reconcile-pitr"
grep -q "expired_unrevoked=2 revoke_overdue=1" "$tmp/reconcile-pitr"
jq -e '(.calls.Reconcile // 0) >= 1 and (.calls.Apply // 0) == 0 and (.calls.Revoke // 0) == 0 and (.calls.CancelInvitation // 0) == 0' \
  "$tmp/mock-pitr.json" >/dev/null || { echo "provider calls: $(jq -c .calls "$tmp/mock-pitr.json")" >&2; exit 1; }
[ "$(psqlc pitr -c 'SELECT count(*) FROM river_job')" = 0 ] || { echo "read-only reconcile enqueued jobs" >&2; exit 1; }
echo "test-backup: OK ($(wc -l <"$tmp/src.sum") tables equal after dump restore and after PITR to $target)"
