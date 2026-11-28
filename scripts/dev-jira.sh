#!/usr/bin/env bash
# DEV ONLY: play Jira against a local `make dev` (LG_DEV_PROVIDERS=fake): a signed jira:issue_created webhook.
#   scripts/dev-jira.sh <catalog-id> <duration> <reason...>
# The reporter and initiating user is bob (jira-bob; LG_DEV_AS=alice for jira-alice; seeded by internal/devfakes).
# Each call is a new issue (key DEV-<n>) and webhook id. Target: http://127.0.0.1:$LG_DEV_APP_PORT (8080), secret from
# scripts/dev.sh. Prints the JSON reply ({"status":"PENDING_APPROVAL","request_id":...}). Requires curl, jq, openssl.
set -euo pipefail
# shellcheck source=scripts/dev.sh
source "$(dirname "${BASH_SOURCE[0]}")/dev.sh"
[ $# -ge 3 ] || { echo "usage: $0 <catalog-id> <duration> <reason...>" >&2; exit 2; }
catalog="$1" duration="$2"; shift 2
account="jira-${LG_DEV_AS:-bob}"
body="$(jq -cn --arg a "$account" --arg k "DEV-$(date +%s)$RANDOM" --arg c "$catalog" --arg d "$duration" --arg r "$*" \
  '{webhookEvent:"jira:issue_created",user:{accountId:$a},issue:{key:$k,fields:{reporter:{accountId:$a},
    customfield_catalog:$c,customfield_duration:$d,customfield_reason:$r}}}')"
sig="$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$LG_DEV_JIRA_SECRET" -r | cut -d' ' -f1)"
curl -sS --fail-with-body -X POST "http://127.0.0.1:$LG_DEV_APP_PORT/api/v1/integrations/jira/webhook" -H 'Content-Type: application/json' \
  -H "X-Hub-Signature: sha256=$sig" -H "X-Atlassian-Webhook-Identifier: dev-$(date +%s%N)" --data-raw "$body"
echo
