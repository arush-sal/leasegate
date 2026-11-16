#!/usr/bin/env bash
# `make dev`: local stack for development. DEV ONLY (Env=dev, mock provider, static directory, plain-http cookies).
#   scripts/dev.sh          infra + migrate + seed + serve + worker + Vite dev server (Ctrl-C stops the processes)
#   scripts/dev.sh infra    only PostgreSQL 18.7 + Dex via docker compose; prints the exports to use
#   scripts/dev.sh seed     (re)apply tests/fixtures/dev/seed.sql; refreshes evidence freshness (24h TTL)
#   scripts/dev.sh down     stop the compose stack and delete its data volume
# Open http://localhost:$LG_DEV_WEB_PORT (default 5173): one origin for the UI, /api and /auth (Vite proxies the last two
# to the API on 127.0.0.1:$LG_DEV_APP_PORT), so the login cookie, the Dex redirect and CSRF all see the same origin.
# LG_DEV_EMBEDDED=1 instead builds the UI into the binary and serves everything on http://localhost:$LG_DEV_APP_PORT.
# Ports: PostgreSQL random on 127.0.0.1; Dex LG_DEV_DEX_PORT (5556); API LG_DEV_APP_PORT (8080); Vite LG_DEV_WEB_PORT
# (5173, strict); metrics LG_DEV_METRICS_PORT (serve, 9090) and LG_DEV_WORKER_METRICS_PORT (worker, 9091).
# Optional: LEASEGATE_APPROVAL_TIMEOUT (e.g. 2m) to see requests time out; the reminder interval follows it down.
# Sourcing this file (scripts/test-e2e.sh) only defines the functions; LG_DEV_STATE and LG_DEV_PROJECT keep it apart.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root="$PWD"
export LG_DEV_PROJECT="${LG_DEV_PROJECT:-leasegate-dev-$(printf '%s' "$root" | cksum | cut -d' ' -f1)}"
export LG_DEV_DEX_PORT="${LG_DEV_DEX_PORT:-5556}" LG_DEV_APP_PORT="${LG_DEV_APP_PORT:-8080}" LG_DEV_WEB_PORT="${LG_DEV_WEB_PORT:-5173}"
export LG_DEV_METRICS_PORT="${LG_DEV_METRICS_PORT:-9090}" LG_DEV_WORKER_METRICS_PORT="${LG_DEV_WORKER_METRICS_PORT:-9091}"
export LG_DEV_PG_PASSWORD=dev-only-not-a-secret
state="${LG_DEV_STATE:-$root/dist/dev}"; mkdir -p "$state"
compose() { docker compose -f deploy/compose/compose.yaml "$@"; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# Compose interpolates every variable on every call (even down/exec), so set them all up front.
# The random Postgres port is chosen once and kept until `down`.
infra_env() {
  sed -e "s/@DEX_PORT@/$LG_DEV_DEX_PORT/g" -e "s/@APP_PORT@/$LG_DEV_APP_PORT/g" -e "s/@WEB_PORT@/$LG_DEV_WEB_PORT/g" \
    deploy/compose/dex/config.yaml >"$state/dex.yaml"
  chmod 644 "$state/dex.yaml"
  export LG_DEV_DEX_CONFIG="$state/dex.yaml"
  [ -s "$state/pg_port" ] || free_port >"$state/pg_port"
  LG_DEV_PG_PORT="$(cat "$state/pg_port")"; export LG_DEV_PG_PORT
  export LEASEGATE_DATABASE_URL="postgres://leasegate:$LG_DEV_PG_PASSWORD@127.0.0.1:$LG_DEV_PG_PORT/leasegate?sslmode=disable"
}

up_infra() { infra_env; compose up -d --wait --quiet-pull postgres dex; }

# public_env <origin>: the browser-facing origin (PUBLIC_URL, OIDC redirect, CSRF trusted origin).
public_env() { export LEASEGATE_PUBLIC_URL="$1" LEASEGATE_OIDC_REDIRECT_URL="$1/auth/callback"; }

dev_env() {
  export LEASEGATE_ENV=dev LEASEGATE_PROVIDERS_MODE=mock
  if [ "${LG_DEV_EMBEDDED:-}" = 1 ]; then public_env "http://localhost:$LG_DEV_APP_PORT"; else public_env "http://localhost:$LG_DEV_WEB_PORT"; fi
  export LEASEGATE_HTTP_ADDR="127.0.0.1:$LG_DEV_APP_PORT" LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_METRICS_PORT"
  export LEASEGATE_OIDC_ISSUER="http://127.0.0.1:$LG_DEV_DEX_PORT/dex" LEASEGATE_OIDC_CLIENT_ID=leasegate
  export LEASEGATE_OIDC_CLIENT_SECRET=dev-only-not-a-secret
  export LEASEGATE_SESSION_INSECURE_DEV_COOKIES=true
  export LEASEGATE_DIRECTORY_MODE=static LEASEGATE_DIRECTORY_STATIC_FILE="$root/tests/fixtures/dev/groups.json"
  export LEASEGATE_AUTH_ALLOWED_DOMAINS=example.com LEASEGATE_AUTH_ALLOWED_CONNECTORS=local
  export LEASEGATE_AUTH_ADMIN_GROUPS=admins@example.com LEASEGATE_AUTH_APPROVER_GROUPS=platform-approvers@example.com
  export LEASEGATE_AUTH_AUDITOR_GROUPS=auditors@example.com
  # Requesters are engineers only: privileged groups log in without the requester role, so carol stays a read-only auditor.
  export LEASEGATE_AUTH_ALLOWED_GROUPS=engineers@example.com
  export LEASEGATE_LOG_LEVEL="${LEASEGATE_LOG_LEVEL:-debug}"
  # A short approval timeout must not sit below the (4h) reminder interval, which config validation refuses.
  if [ -n "${LEASEGATE_APPROVAL_TIMEOUT:-}" ]; then
    export LEASEGATE_APPROVAL_REMINDER_EVERY="${LEASEGATE_APPROVAL_REMINDER_EVERY:-$LEASEGATE_APPROVAL_TIMEOUT}"
  fi
}

seed() {
  compose exec -T -e PGPASSWORD="$LG_DEV_PG_PASSWORD" postgres psql -v ON_ERROR_STOP=1 -q -h 127.0.0.1 -U leasegate -d leasegate <tests/fixtures/dev/seed.sql
}

# build_binary <out> [embedded]: the headless binary, or one with the UI embedded (scripts/stage-web-embed.sh).
build_binary() {
  if [ "${2:-}" = embedded ]; then
    [ -d apps/web/node_modules ] || npm --prefix apps/web ci
    npm --prefix apps/web run build:embedded >/dev/null
    scripts/stage-web-embed.sh >/dev/null
    go build -tags embedded_ui -o "$1" ./cmd/leasegate
  else
    go build -o "$1" ./cmd/leasegate
  fi
}

# wait_http <url> [seconds]: poll until it answers 200.
wait_http() {
  for _ in $(seq 1 "${2:-60}"); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 1; done
  echo "timed out waiting for $1" >&2; return 1
}

banner() {
  cat <<EOF

  LeaseGate dev is up:  $LEASEGATE_PUBLIC_URL
  Sign in with SSO, then the Dex form (password "password" for everyone):
    alice@example.com  requester, approver, admin  approves bob's requests (never her own), emergency grants, revokes
    bob@example.com    requester                   requests mock edges (dev-readers grants; prod-admins/unreviewed blocked)
    carol@example.com  auditor (read only)         sees requests, grants and the audit log; no request or approve actions
  API http://127.0.0.1:$LG_DEV_APP_PORT  metrics http://$LEASEGATE_METRICS_ADDR/metrics (worker :$LG_DEV_WORKER_METRICS_PORT)  Dex $LEASEGATE_OIDC_ISSUER
  Approval timeout ${LEASEGATE_APPROVAL_TIMEOUT:-24h (set LEASEGATE_APPROVAL_TIMEOUT to change)}. Ctrl-C stops; scripts/dev.sh down removes the stack.

EOF
}

[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

cmd="${1:-all}"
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

build_binary "$state/leasegate" "$([ "${LG_DEV_EMBEDDED:-}" = 1 ] && echo embedded || true)"
"$state/leasegate" migrate
seed
"$state/leasegate" serve -addr "$LEASEGATE_HTTP_ADDR" & pids+=($!)
LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_WORKER_METRICS_PORT" "$state/leasegate" worker & pids+=($!)
wait_http "http://127.0.0.1:$LG_DEV_APP_PORT/health/ready"
if [ "${LG_DEV_EMBEDDED:-}" = 1 ] || [ "${LG_DEV_NO_WEB:-}" = 1 ]; then banner; wait -n; exit $?; fi
[ -d apps/web/node_modules ] || npm --prefix apps/web ci
npm --prefix apps/web run dev -- --host 127.0.0.1 & pids+=($!)
wait_http "http://127.0.0.1:$LG_DEV_WEB_PORT/" 30
banner
wait -n
