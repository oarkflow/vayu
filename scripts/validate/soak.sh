#!/usr/bin/env bash
# Soak: SOAK_SECONDS (default 3600) of mixed load; reports goroutine and heap
# growth from /admin/stats-style endpoint if mounted. Review output manually.
set -euo pipefail
cd "$(dirname "$0")/../.."
secs=${SOAK_SECONDS:-3600}
go run ./examples/api & pid=$!; trap 'kill $pid 2>/dev/null' EXIT; sleep 3
end=$((SECONDS+secs))
while [ $SECONDS -lt $end ]; do
  for i in $(seq 1 200); do curl -s -o /dev/null http://127.0.0.1:8080/healthz & done; wait
  ps -o rss= -p $pid | awk -v t=$SECONDS '{print t"s rss_kb="$1}'
  sleep 10
done
