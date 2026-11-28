#!/usr/bin/env bash
# `make test-e2e`: a throwaway LeaseGate stack for browser tests. DEV ONLY data (tests/fixtures/dev), never real providers.
# Compose PostgreSQL 18.7 + Dex + Mailpit under a unique project on random 127.0.0.1 ports (never make dev's ports or
# project), migrate, seed, then run (providers LG_DEV_PROVIDERS, default fake as in make dev):
#   - the embedded binary (UI + API + /auth on one origin)          E2E_BASE_URL
#   - a second API process behind the Vite dev proxy (make dev path)  E2E_VITE_BASE_URL   (skip with E2E_SKIP_VITE=1)
#   - one worker with short reconcile/overdue intervals so grants expire within seconds (it seeds the fakes)
# then the command given as arguments (default: npm --prefix apps/web run e2e) with the E2E_* variables exported.
# Everything is stopped and removed on exit; the exit status is the command's. Logs: $E2E_STATE_DIR/*.log (kept on
# failure when E2E_KEEP_LOGS=1 is set). Requires docker, go, node (.nvmrc), python3, curl.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export LG_DEV_PROJECT="leasegate-e2e-$$-$RANDOM" LG_DEV_STATE
LG_DEV_STATE="$(mktemp -d "${TMPDIR:-/tmp}/leasegate-e2e.XXXXXX")"
# shellcheck source=scripts/dev.sh
source scripts/dev.sh
state="$LG_DEV_STATE"
export LG_DEV_DEX_PORT LG_DEV_APP_PORT LG_DEV_WEB_PORT LG_DEV_WORKER_METRICS_PORT LG_DEV_SMTP_PORT LG_DEV_MAIL_UI_PORT
LG_DEV_DEX_PORT="$(free_port)" LG_DEV_APP_PORT="$(free_port)" LG_DEV_WEB_PORT="$(free_port)"
LG_DEV_WORKER_METRICS_PORT="$(free_port)" LG_DEV_SMTP_PORT="$(free_port)" LG_DEV_MAIL_UI_PORT="$(free_port)"
vite_app_port="$(free_port)"

pids=()
teardown() {
  local rc=$?
  trap - EXIT INT TERM
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ] && [ "${E2E_KEEP_LOGS:-}" = 1 ]; then echo "test-e2e: logs kept in $state" >&2; else rm -rf "$state"; fi
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

up_infra
dev_env
export LEASEGATE_LOG_LEVEL=info
# Test-only timings: expiry (reconcile) and overdue detection every 2s; no write budget in the way of a spec run.
export LEASEGATE_JOBS_RECONCILE_EVERY=2s LEASEGATE_JOBS_OVERDUE_EVERY=2s LEASEGATE_OUTBOX_POLL_EVERY=500ms
export LEASEGATE_RATE_LIMIT_WRITES_PER_ACTOR_PER_MINUTE=1000

build_binary "$state/leasegate" embedded
"$state/leasegate" migrate >"$state/migrate.log" 2>&1
seed

# serve_on <app port> <browser origin> <log name>
serve_on() {
  (public_env "$2"; LEASEGATE_METRICS_ADDR="127.0.0.1:$(free_port)" exec "$state/leasegate" serve -addr "127.0.0.1:$1") >"$state/$3.log" 2>&1 &
  pids+=($!)
}
serve_on "$LG_DEV_APP_PORT" "http://localhost:$LG_DEV_APP_PORT" serve
(worker_env; LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_WORKER_METRICS_PORT" exec "$state/leasegate" worker) >"$state/worker.log" 2>&1 & pids+=($!)
wait_http "http://127.0.0.1:$LG_DEV_APP_PORT/health/ready"
wait_http "http://127.0.0.1:$LG_DEV_WORKER_METRICS_PORT/health/ready" # fake mode: seeded before ready
export E2E_BASE_URL="http://localhost:$LG_DEV_APP_PORT"

if [ "${E2E_SKIP_VITE:-}" != 1 ]; then
  serve_on "$vite_app_port" "http://localhost:$LG_DEV_WEB_PORT" serve-vite
  wait_http "http://127.0.0.1:$vite_app_port/health/ready"
  (cd apps/web && LG_DEV_APP_PORT="$vite_app_port" exec node_modules/.bin/vite --host 127.0.0.1) >"$state/vite.log" 2>&1 & pids+=($!)
  wait_http "http://127.0.0.1:$LG_DEV_WEB_PORT/" 60
  export E2E_VITE_BASE_URL="http://localhost:$LG_DEV_WEB_PORT"
fi

export E2E_DEX_ISSUER="$LEASEGATE_OIDC_ISSUER" E2E_DATABASE_URL="$LEASEGATE_DATABASE_URL" E2E_STATE_DIR="$state"
export E2E_USERS="alice@example.com,bob@example.com,carol@example.com" E2E_PASSWORD=password
export E2E_RECONCILE_SECONDS=2 E2E_PROVIDERS="$LG_DEV_PROVIDERS" E2E_MAILPIT_URL="http://127.0.0.1:$LG_DEV_MAIL_UI_PORT"
echo "test-e2e: embedded $E2E_BASE_URL  vite ${E2E_VITE_BASE_URL:-skipped}  dex $E2E_DEX_ISSUER  providers $LG_DEV_PROVIDERS  project $LG_DEV_PROJECT"
if [ $# -eq 0 ]; then
  # Fetch the pinned Playwright's Chromium on first run (no-op when cached).
  npm --prefix apps/web exec -- playwright install chromium
  set -- npm --prefix apps/web run e2e
fi
"$@"
