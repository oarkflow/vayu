#!/usr/bin/env bash
# Kavach example smoke test. Starts the example if not already running.
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8091}"
started=""
if ! curl -fsS "$BASE/ledger/head" >/dev/null 2>&1; then
  (cd "$(dirname "$0")/../.." && go build -o /tmp/kavach-example ./examples/kavach && /tmp/kavach-example >/tmp/kavach-example.log 2>&1 & echo $! > /tmp/kavach-example.pid)
  started=1
  for _ in $(seq 1 50); do curl -fsS "$BASE/ledger/head" >/dev/null 2>&1 && break; sleep 0.2; done
fi
cleanup() { [ -n "$started" ] && kill "$(cat /tmp/kavach-example.pid)" 2>/dev/null || true; }
trap cleanup EXIT

echo "1. pay without cap -> 401"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/invoices/991/pay")
[ "$code" = 401 ] || { echo "FAIL expected 401 got $code"; exit 1; }

echo "2. mint cap"
CAP=$(curl -fsS -X POST "$BASE/mint" | sed -n 's/.*"cap":"\([^"]*\)".*/\1/p')
[ -n "$CAP" ] || { echo "FAIL no cap"; exit 1; }

echo "3. pay with cap -> 200, sealed amount opened"
curl -fsS -X POST "$BASE/invoices/991/pay" -H "Authorization: Cap $CAP" | grep -q '"amount":"50000"' || { echo FAIL; exit 1; }

echo "4. replay same cap (max_uses=1) -> denied"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/invoices/991/pay" -H "Authorization: Cap $CAP")
[ "$code" != 200 ] || { echo "FAIL replay accepted"; exit 1; }
echo "   replay status: $code"

echo "5. ledger head"
curl -fsS "$BASE/ledger/head"; echo
echo "KAVACH EXAMPLE OK"
