#!/usr/bin/env bash
# DEV ONLY: play Slack against a local `make dev` (LG_DEV_PROVIDERS=fake) with correctly signed requests.
#   scripts/dev-slack.sh request <catalog-id> [duration] <reason...>   slash command /leasegate request (as bob)
#   scripts/dev-slack.sh status <request-id>                           slash command /leasegate status (as bob)
#   scripts/dev-slack.sh approve <request-id>                          approval message Approve click (as alice)
# (Reject opens a Slack modal, which a local stack cannot show: reject in the portal.)
# LG_DEV_AS=alice|bob overrides the Slack user (seeded mappings TLGDEV:UALICE, TLGDEV:UBOB; internal/devfakes).
# Target: http://127.0.0.1:$LG_DEV_APP_PORT (8080), signing secret from scripts/dev.sh. Prints Slack's JSON reply.
# Requires curl, jq, openssl.
set -euo pipefail
# shellcheck source=scripts/dev.sh
source "$(dirname "${BASH_SOURCE[0]}")/dev.sh"

# post <path> <body>: Slack's v0 signature over "v0:<timestamp>:<body>".
post() {
  local ts sig
  ts="$(date +%s)"
  sig="$(printf 'v0:%s:%s' "$ts" "$2" | openssl dgst -sha256 -hmac "$LG_DEV_SLACK_SECRET" -r | cut -d' ' -f1)"
  curl -sS --fail-with-body -X POST "http://127.0.0.1:$LG_DEV_APP_PORT/api/v1/integrations/slack/$1" \
    -H 'Content-Type: application/x-www-form-urlencoded' -H "X-Slack-Request-Timestamp: $ts" -H "X-Slack-Signature: v0=$sig" \
    --data-raw "$2"
  echo
}
uri() { jq -rn --arg v "$1" '$v|@uri'; }
trigger() { printf 'dev-%s-%s' "$(date +%s%N)" "$RANDOM"; }

cmd="${1:-}"; shift || true
case "$cmd" in
  request|status)
    [ $# -ge 1 ] || { echo "usage: $0 request <catalog-id> [duration] <reason...> | status <request-id>" >&2; exit 2; }
    user="U$(printf '%s' "${LG_DEV_AS:-bob}" | tr '[:lower:]' '[:upper:]')"
    post commands "team_id=TLGDEV&user_id=$user&trigger_id=$(trigger)&text=$(uri "$cmd $*")" ;;
  approve)
    [ $# -eq 1 ] || { echo "usage: $0 approve <request-id>" >&2; exit 2; }
    user="U$(printf '%s' "${LG_DEV_AS:-alice}" | tr '[:lower:]' '[:upper:]')"
    payload="$(jq -cn --arg u "$user" --arg t "$(trigger)" --arg id "$1" \
      '{type:"block_actions",team:{id:"TLGDEV"},user:{id:$u},trigger_id:$t,actions:[{action_id:"approve",value:$id}]}')"
    post interactions "payload=$(uri "$payload")" ;;
  *) echo "usage: $0 request|status|approve ..." >&2; exit 2 ;;
esac
