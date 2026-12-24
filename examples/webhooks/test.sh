#!/usr/bin/env bash
# Smoke test for the webhook server and client. Start the example with
#   go run . -allow-private
# Covers: signature/timestamp rejection, accept + duplicate suppression,
# subscription validation, and the sender's retry and dead-letter paths.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8089
SECRET=whsec_demo_change_me
require_command curl
require_command openssl

sign() { # sign <timestamp> <body>
  printf '%s.%s' "$1" "$2" | openssl dgst -sha256 -hmac "$SECRET" | sed 's/^.* //' | sed 's/^/sha256=/'
}
post_signed() { # post_signed <id> <ts> <body> <status> <text>
  local sig; sig=$(sign "$2" "$3")
  http_check POST /hooks/inbound "$4" "$5" -H 'Content-Type: application/json' \
    -H "X-Webhook-ID: $1" -H "X-Webhook-Timestamp: $2" -H "X-Webhook-Signature: $sig" --data "$3"
}

RUN="$(date +%s)$RANDOM"
NOW=$(date +%s)
BODY='{"event":"ping"}'

http_check POST /hooks/inbound 401 '' -H 'Content-Type: application/json' \
  -H "X-Webhook-ID: u-$RUN" --data "$BODY"
http_check POST /hooks/inbound 401 '' -H "X-Webhook-ID: x-$RUN" \
  -H "X-Webhook-Timestamp: $NOW" -H 'X-Webhook-Signature: sha256=deadbeef' --data "$BODY"
post_signed "stale-$RUN" "$((NOW - 3600))" "$BODY" 401 ''
post_signed "evt-$RUN" "$NOW" "$BODY" 202 '"accepted"'
post_signed "evt-$RUN" "$NOW" "$BODY" 200 '"duplicate"'

# Subscription validation.
http_check POST /api/subscriptions 422 'must be https' -H 'Content-Type: application/json' \
  --data '{"url":"ftp://example.com/x","secret":"0123456789abcdef"}'
http_check POST /api/subscriptions 422 'at least 16' -H 'Content-Type: application/json' \
  --data "{\"url\":\"$BASE/hooks/inbound\",\"secret\":\"short\"}"

# Sender: one healthy, one flaky (2x503 then 200), one permanently rejecting.
EV="test.$RUN"
for path in "inbound" "flaky?run=$RUN" "reject?run=$RUN"; do
  http_check POST /api/subscriptions 201 '"id"' -H 'Content-Type: application/json' \
    --data "{\"url\":\"$BASE/hooks/$path\",\"secret\":\"$SECRET\",\"events\":\"$EV\"}"
done
http_check POST /api/events 202 '"queued":3' -H 'Content-Type: application/json' \
  --data "{\"event\":\"$EV\",\"payload\":{\"n\":1}}"

# Poll for the outcomes (backoff is 200ms, 400ms).
for _ in $(seq 1 40); do
  out=$(curl -fsS "$BASE/api/deliveries")
  if [[ "$out" == *"flaky?run=$RUN\",\"status\":\"delivered\",\"attempts\":3"* && \
        "$out" == *"reject?run=$RUN\",\"status\":\"dead\",\"attempts\":1"* ]]; then
    echo 'PASS flaky endpoint delivered after 3 attempts'
    echo 'PASS rejecting endpoint dead-lettered after 1 attempt (non-retryable 4xx)'
    http_check GET /hooks/stats 200 '"processed"'
    echo 'webhook smoke checks passed.'
    exit 0
  fi
  sleep 0.25
done
echo "FAIL delivery outcomes not reached; last: $out" >&2
exit 1
