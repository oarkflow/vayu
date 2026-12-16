#!/usr/bin/env bash
# Check the HTTP page, SSE event stream and WebSocket welcome/echo exchange.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8082
require_command curl
require_command python3

http_check GET / 200 'WS /chat'
stream=$(mktemp)
trap 'rm -f "$stream"' EXIT
set +e
curl --silent --max-time 2 -N "$BASE/events" >"$stream" 2>/dev/null
curl_status=$?
set -e
if [[ $curl_status -ne 28 ]] || ! grep -q 'event: tick' "$stream" || ! grep -q 'data:' "$stream"; then
  echo "FAIL SSE stream: expected tick event before curl's 2-second timeout (curl exit $curl_status)" >&2
  cat "$stream" >&2
  exit 1
fi
echo 'PASS GET /events -> received SSE tick (stream intentionally left open until timeout)'
python3 "$(dirname "$0")/ws_smoke.py" "${BASE#http://}"
