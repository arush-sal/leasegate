#!/usr/bin/env bash
# `make dev`: local stack for development. DEV ONLY (Env=dev, mock provider, static directory, plain-http cookies).
#   scripts/dev.sh          infra + migrate + seed + serve + worker + Vite dev server (Ctrl-C stops the processes)
#   scripts/dev.sh infra    only PostgreSQL 18.7 + Dex via docker compose; prints the exports to use
#   scripts/dev.sh seed     (re)apply tests/fixtures/dev/seed.sql; refreshes evidence freshness (24h TTL)
#   scripts/dev.sh down     stop the compose stack and delete its data volume
# Ports: PostgreSQL random on 127.0.0.1; Dex LG_DEV_DEX_PORT (default 5556); API LG_DEV_APP_PORT (default 8080);
# metrics LG_DEV_METRICS_PORT (serve, default 9090) and LG_DEV_WORKER_METRICS_PORT (worker, default 9091).
# Log in at http://localhost:5173 (Vite; proxies /api). Users alice/bob/carol, password "password".
# The Dex callback and cookies use PUBLIC_URL http://localhost:$LG_DEV_APP_PORT, so start the login at
# http://localhost:$LG_DEV_APP_PORT/auth/login (cookies are shared across ports on localhost).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root="$PWD"
cmd="${1:-all}"
export LG_DEV_PROJECT="${LG_DEV_PROJECT:-leasegate-dev-$(printf '%s' "$root" | cksum | cut -d' ' -f1)}"
export LG_DEV_DEX_PORT="${LG_DEV_DEX_PORT:-5556}" LG_DEV_APP_PORT="${LG_DEV_APP_PORT:-8080}"
export LG_DEV_METRICS_PORT="${LG_DEV_METRICS_PORT:-9090}" LG_DEV_WORKER_METRICS_PORT="${LG_DEV_WORKER_METRICS_PORT:-9091}"
export LG_DEV_PG_PASSWORD=dev-only-not-a-secret
state="$root/dist/dev"; mkdir -p "$state"
compose() { docker compose -f deploy/compose/compose.yaml "$@"; }

# Compose interpolates every variable on every call (even down/exec), so set them all up front.
# The random Postgres port is chosen once and kept until `down`.
infra_env() {
  sed -e "s/@DEX_PORT@/$LG_DEV_DEX_PORT/g" -e "s/@APP_PORT@/$LG_DEV_APP_PORT/g" deploy/compose/dex/config.yaml >"$state/dex.yaml"
  export LG_DEV_DEX_CONFIG="$state/dex.yaml"
  [ -s "$state/pg_port" ] || python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])' >"$state/pg_port"
  LG_DEV_PG_PORT="$(cat "$state/pg_port")"; export LG_DEV_PG_PORT
  export LEASEGATE_DATABASE_URL="postgres://leasegate:$LG_DEV_PG_PASSWORD@127.0.0.1:$LG_DEV_PG_PORT/leasegate?sslmode=disable"
}

up_infra() { infra_env; compose up -d --wait --quiet-pull postgres dex; }

dev_env() {
  export LEASEGATE_ENV=dev LEASEGATE_PROVIDERS_MODE=mock
  export LEASEGATE_PUBLIC_URL="http://localhost:$LG_DEV_APP_PORT" LEASEGATE_HTTP_ADDR="127.0.0.1:$LG_DEV_APP_PORT"
  export LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_METRICS_PORT"
  export LEASEGATE_OIDC_ISSUER="http://127.0.0.1:$LG_DEV_DEX_PORT/dex" LEASEGATE_OIDC_CLIENT_ID=leasegate
  export LEASEGATE_OIDC_CLIENT_SECRET=dev-only-not-a-secret LEASEGATE_OIDC_REDIRECT_URL="http://localhost:$LG_DEV_APP_PORT/auth/callback"
  export LEASEGATE_SESSION_INSECURE_DEV_COOKIES=true
  export LEASEGATE_DIRECTORY_MODE=static LEASEGATE_DIRECTORY_STATIC_FILE="$root/tests/fixtures/dev/groups.json"
  export LEASEGATE_AUTH_ALLOWED_DOMAINS=example.com LEASEGATE_AUTH_ALLOWED_CONNECTORS=local
  export LEASEGATE_AUTH_ADMIN_GROUPS=admins@example.com LEASEGATE_AUTH_APPROVER_GROUPS=platform-approvers@example.com
  export LEASEGATE_AUTH_AUDITOR_GROUPS=auditors@example.com
  export LEASEGATE_AUTH_ALLOWED_GROUPS=engineers@example.com,admins@example.com,platform-approvers@example.com,auditors@example.com
  export LEASEGATE_LOG_LEVEL=debug
}

seed() {
  compose exec -T -e PGPASSWORD="$LG_DEV_PG_PASSWORD" postgres psql -v ON_ERROR_STOP=1 -q -h 127.0.0.1 -U leasegate -d leasegate <tests/fixtures/dev/seed.sql
}

case "$cmd" in
  down) infra_env; compose down -v --remove-orphans; rm -f "$state/pg_port"; exit 0 ;;
  infra) up_infra; dev_env
    echo "postgres: $LEASEGATE_DATABASE_URL"; echo "dex issuer: $LEASEGATE_OIDC_ISSUER (alice|bob|carol@example.com / password)"; exit 0 ;;
  seed) up_infra; seed; exit 0 ;;
  all) ;;
  *) echo "usage: scripts/dev.sh [all|infra|seed|down]" >&2; exit 2 ;;
esac

up_infra; dev_env
pids=()
cleanup() { trap - EXIT INT TERM; for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; echo "stopped (stack kept; scripts/dev.sh down removes it)"; }
trap cleanup EXIT INT TERM

go build -o "$state/leasegate" ./cmd/leasegate
"$state/leasegate" migrate
seed
"$state/leasegate" serve -addr "$LEASEGATE_HTTP_ADDR" & pids+=($!)
LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_WORKER_METRICS_PORT" "$state/leasegate" worker & pids+=($!)
echo "API http://localhost:$LG_DEV_APP_PORT  metrics http://$LEASEGATE_METRICS_ADDR/metrics (worker :$LG_DEV_WORKER_METRICS_PORT)  Dex http://127.0.0.1:$LG_DEV_DEX_PORT/dex"
if [ "${LG_DEV_NO_WEB:-}" = 1 ]; then wait -n; exit $?; fi
[ -d apps/web/node_modules ] || npm --prefix apps/web ci
npm --prefix apps/web run dev -- --host 127.0.0.1 & pids+=($!)
wait -n
