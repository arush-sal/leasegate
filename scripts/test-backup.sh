#!/usr/bin/env bash
# make test-backup: seeded PostgreSQL -> scripts/backup.sh -> scripts/restore.sh into a fresh PostgreSQL ->
# leasegate doctor passes -> migrations at head -> leasegate reconcile --read-only makes no provider writes (mock
# provider call counters) -> every table's data equals the source. Throwaway containers on 127.0.0.1 random ports,
# random passwords, unique names; everything is removed on exit. Requires docker, jq, python3.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=postgres:18.7@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b
id="leasegate-bk-$$-$RANDOM"
tmp="$(mktemp -d)"
oidc_pid=
cleanup() {
  docker rm -f "$id-src" "$id-dst" >/dev/null 2>&1 || true
  [ -z "$oidc_pid" ] || kill "$oidc_pid" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
pw="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
export PGPASSWORD="$pw" # forwarded by name to the pg tools; never in a URL or argv
declare -A url
for c in src dst; do
  docker run -d --name "$id-$c" -e POSTGRES_PASSWORD="$pw" -p 127.0.0.1::5432 "$image" >/dev/null
done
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
echo "test-backup: OK ($(wc -l <"$tmp/src.sum") tables equal)"
