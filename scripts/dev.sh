#!/usr/bin/env bash
# `make dev`: local stack for development. DEV ONLY (Env=dev, fake providers, static directory, plain-http cookies).
#   scripts/dev.sh          infra + migrate + seed + serve + worker + Vite dev server (Ctrl-C stops the processes)
#   scripts/dev.sh infra    only PostgreSQL 18.7 + Dex + Mailpit via docker compose; prints the exports to use
#   scripts/dev.sh seed     (re)apply tests/fixtures/dev/seed.sql; refreshes evidence freshness (24h TTL)
#   scripts/dev.sh down     stop the compose stack and delete its data volume
# Open http://localhost:$LG_DEV_WEB_PORT (default 5173): one origin for the UI, /api and /auth (Vite proxies the last two
# to the API on 127.0.0.1:$LG_DEV_APP_PORT), so the login cookie, the Dex redirect and CSRF all see the same origin.
# LG_DEV_EMBEDDED=1 instead builds the UI into the binary and serves everything on http://localhost:$LG_DEV_APP_PORT.
# Ports: PostgreSQL random on 127.0.0.1; Dex LG_DEV_DEX_PORT (5556); API LG_DEV_APP_PORT (8080); Vite LG_DEV_WEB_PORT
# (5173, strict); metrics LG_DEV_METRICS_PORT (serve, 9090) and LG_DEV_WORKER_METRICS_PORT (worker, 9091); Mailpit
# SMTP LG_DEV_SMTP_PORT (1025) and UI LG_DEV_MAIL_UI_PORT (8025).
# Providers: LG_DEV_PROVIDERS=fake (default: the mock provider plus in-memory AWS IAM, EKS and GitHub fakes that the
# worker seeds, internal/devfakes) or LG_DEV_PROVIDERS=mock (the mock provider only, the old behaviour). Fake mode also
# enables Slack and Jira intake with dev-only secrets (scripts/dev-slack.sh, scripts/dev-jira.sh); their notifications
# go to the worker's /dev/capture endpoint, which only logs them. Email always goes to Mailpit.
# Optional: LEASEGATE_APPROVAL_TIMEOUT (e.g. 2m) to see requests time out; the reminder interval follows it down.
# Sourcing this file (scripts/test-e2e.sh, dev-slack.sh, dev-jira.sh) only defines the functions and variables;
# LG_DEV_STATE and LG_DEV_PROJECT keep it apart.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root="$PWD"
export LG_DEV_PROJECT="${LG_DEV_PROJECT:-leasegate-dev-$(printf '%s' "$root" | cksum | cut -d' ' -f1)}"
export LG_DEV_DEX_PORT="${LG_DEV_DEX_PORT:-5556}" LG_DEV_APP_PORT="${LG_DEV_APP_PORT:-8080}" LG_DEV_WEB_PORT="${LG_DEV_WEB_PORT:-5173}"
export LG_DEV_METRICS_PORT="${LG_DEV_METRICS_PORT:-9090}" LG_DEV_WORKER_METRICS_PORT="${LG_DEV_WORKER_METRICS_PORT:-9091}"
export LG_DEV_SMTP_PORT="${LG_DEV_SMTP_PORT:-1025}" LG_DEV_MAIL_UI_PORT="${LG_DEV_MAIL_UI_PORT:-8025}"
export LG_DEV_PROVIDERS="${LG_DEV_PROVIDERS:-fake}"
export LG_DEV_PG_PASSWORD=dev-only-not-a-secret
# Dev-only channel secrets, shared with scripts/dev-slack.sh and scripts/dev-jira.sh.
export LG_DEV_SLACK_SECRET=dev-only-slack-signing-secret LG_DEV_JIRA_SECRET=dev-only-jira-webhook-secret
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

up_infra() { infra_env; compose up -d --wait --quiet-pull postgres dex mailpit; }

# public_env <origin>: the browser-facing origin (PUBLIC_URL, OIDC redirect, CSRF trusted origin).
public_env() { export LEASEGATE_PUBLIC_URL="$1" LEASEGATE_OIDC_REDIRECT_URL="$1/auth/callback"; }

dev_env() {
  export LEASEGATE_ENV=dev LEASEGATE_PROVIDERS_MODE="$LG_DEV_PROVIDERS"
  if [ "${LG_DEV_EMBEDDED:-}" = 1 ]; then public_env "http://localhost:$LG_DEV_APP_PORT"; else public_env "http://localhost:$LG_DEV_WEB_PORT"; fi
  export LEASEGATE_HTTP_ADDR="127.0.0.1:$LG_DEV_APP_PORT" LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_METRICS_PORT"
  export LEASEGATE_OIDC_ISSUER="http://127.0.0.1:$LG_DEV_DEX_PORT/dex" LEASEGATE_OIDC_CLIENT_ID=leasegate
  export LEASEGATE_OIDC_CLIENT_SECRET=dev-only-not-a-secret
  export LEASEGATE_SESSION_INSECURE_DEV_COOKIES=true
  export LEASEGATE_DIRECTORY_MODE=static LEASEGATE_DIRECTORY_STATIC_FILE="$root/tests/fixtures/dev/groups.json"
  export LEASEGATE_AUTH_ALLOWED_DOMAINS=example.com LEASEGATE_AUTH_ALLOWED_CONNECTORS=local
  export LEASEGATE_AUTH_ADMIN_GROUPS=admins@example.com LEASEGATE_AUTH_APPROVER_GROUPS=platform-approvers@example.com
  export LEASEGATE_AUTH_AUDITOR_GROUPS=auditors@example.com
  export LEASEGATE_POLICY_DATA_FILE="$root/tests/fixtures/dev/policy-data.yaml"
  # Requesters are engineers only: privileged groups log in without the requester role, so carol stays a read-only auditor.
  export LEASEGATE_AUTH_ALLOWED_GROUPS=engineers@example.com
  export LEASEGATE_LOG_LEVEL="${LEASEGATE_LOG_LEVEL:-debug}"
  # A short approval timeout must not sit below the (4h) reminder interval, which config validation refuses.
  if [ -n "${LEASEGATE_APPROVAL_TIMEOUT:-}" ]; then
    export LEASEGATE_APPROVAL_REMINDER_EVERY="${LEASEGATE_APPROVAL_REMINDER_EVERY:-$LEASEGATE_APPROVAL_TIMEOUT}"
  fi
  export LEASEGATE_EMAIL_ENABLED=true LEASEGATE_EMAIL_SMTP_ADDR="127.0.0.1:$LG_DEV_SMTP_PORT" LEASEGATE_EMAIL_FROM=leasegate-dev@example.com
  if [ "$LG_DEV_PROVIDERS" = fake ]; then
    # Intake secrets (both processes). The worker's sinks post to its own dev capture endpoint, never Slack or Jira.
    local capture="http://127.0.0.1:$LG_DEV_WORKER_METRICS_PORT/dev/capture"
    export LEASEGATE_SLACK_ENABLED=true LEASEGATE_SLACK_SIGNING_SECRET="$LG_DEV_SLACK_SECRET" LEASEGATE_SLACK_ENDPOINT="$capture/slack"
    export LEASEGATE_JIRA_ENABLED=true LEASEGATE_JIRA_WEBHOOK_SECRET="$LG_DEV_JIRA_SECRET" LEASEGATE_JIRA_BASE_URL="$capture/jira"
    export LEASEGATE_JIRA_CATALOG_FIELD=customfield_catalog LEASEGATE_JIRA_DURATION_FIELD=customfield_duration
    export LEASEGATE_JIRA_REASON_FIELD=customfield_reason
  fi
}

# worker_env: worker-only channel credentials (serve refuses them). Dev-only values; the capture endpoint ignores them.
worker_env() {
  if [ "$LG_DEV_PROVIDERS" = fake ]; then
    export LEASEGATE_SLACK_BOT_TOKEN=dev-only-slack-bot-token LEASEGATE_JIRA_STATUS_TRACKING=true
    export LEASEGATE_JIRA_API_USER=leasegate-dev LEASEGATE_JIRA_API_TOKEN=dev-only-jira-api-token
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

  LeaseGate dev is up:  $LEASEGATE_PUBLIC_URL   (providers: $LG_DEV_PROVIDERS)
  Sign in with SSO, then the Dex form (password "password" for everyone):
    alice@example.com  requester, approver, admin  approves or rejects bob's requests (never her own); admin pages
    bob@example.com    requester                   requests mock edges (dev-readers grants; prod-admins/unreviewed blocked)
    carol@example.com  auditor (read only)         sees requests, grants and the audit log; no request or approve actions
  API http://127.0.0.1:$LG_DEV_APP_PORT  metrics http://$LEASEGATE_METRICS_ADDR/metrics (worker :$LG_DEV_WORKER_METRICS_PORT)  Dex $LEASEGATE_OIDC_ISSUER
  Mailpit (every email the worker sends): http://127.0.0.1:$LG_DEV_MAIL_UI_PORT
EOF
  if [ "$LG_DEV_PROVIDERS" = fake ]; then cat <<EOF
  Fake AWS IAM (account 111122223333), EKS (dev-cluster; prod-cluster protected) and GitHub (org acme-dev) are seeded;
  alice and bob are mapped (IAM alice-dev/bob-dev, GitHub pre-linked): Request access -> AWS IAM, Amazon EKS or GitHub.
  Slack: scripts/dev-slack.sh request dev-oncall 10m <reason>   (as bob; LG_DEV_AS=alice to switch)
         scripts/dev-slack.sh status <request-id>    scripts/dev-slack.sh approve <request-id>   (approves as alice)
  Jira:  scripts/dev-jira.sh dev-readonly 1h <reason>   (as bob). Slack/Jira notifications: worker log "dev capture".
EOF
  fi
  cat <<EOF
  Approval timeout ${LEASEGATE_APPROVAL_TIMEOUT:-24h (set LEASEGATE_APPROVAL_TIMEOUT to change)}. Ctrl-C stops; scripts/dev.sh down removes the stack.

EOF
}

[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

cmd="${1:-all}"
case "$cmd" in
  down) infra_env; compose down -v --remove-orphans; rm -f "$state/pg_port"; exit 0 ;;
  infra) up_infra; dev_env
    echo "postgres: $LEASEGATE_DATABASE_URL"; echo "dex issuer: $LEASEGATE_OIDC_ISSUER (alice|bob|carol@example.com / password)"
    echo "mailpit: http://127.0.0.1:$LG_DEV_MAIL_UI_PORT (smtp 127.0.0.1:$LG_DEV_SMTP_PORT)"; exit 0 ;;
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
(worker_env; LEASEGATE_METRICS_ADDR="127.0.0.1:$LG_DEV_WORKER_METRICS_PORT" exec "$state/leasegate" worker) & pids+=($!)
wait_http "http://127.0.0.1:$LG_DEV_APP_PORT/health/ready"
# In fake mode the worker seeds the fakes and the database before it reports ready.
wait_http "http://127.0.0.1:$LG_DEV_WORKER_METRICS_PORT/health/ready"
if [ "${LG_DEV_EMBEDDED:-}" = 1 ] || [ "${LG_DEV_NO_WEB:-}" = 1 ]; then banner; wait -n; exit $?; fi
[ -d apps/web/node_modules ] || npm --prefix apps/web ci
npm --prefix apps/web run dev -- --host 127.0.0.1 & pids+=($!)
wait_http "http://127.0.0.1:$LG_DEV_WEB_PORT/" 30
banner
wait -n
