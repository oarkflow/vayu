#!/usr/bin/env bash
# Reachability smoke check: the WebTransport endpoint speaks HTTP/3 CONNECT
# on UDP :4433, which plain curl cannot drive end-to-end (a browser client
# snippet is in main.go; wire behavior is covered by
# TestWebTransportStreamsEndToEnd in the repository root). This script
# verifies the server answers over HTTP/3 at all.
set -euo pipefail
command -v curl >/dev/null 2>&1 || { echo 'Missing required command: curl' >&2; exit 1; }
if ! curl --version | grep -qi 'HTTP3'; then
  echo 'curl lacks HTTP/3 support. Rebuild/install curl with HTTP/3 (QUIC) support.' >&2
  exit 2
fi
code=$(curl --http3-only -sk --max-time 8 -o /dev/null -w '%{http_code}' https://127.0.0.1:4433/wt || true)
if [ -z "$code" ] || [ "$code" = "000" ]; then
  echo 'FAIL: no HTTP/3 response from https://127.0.0.1:4433/wt (is the example running with cert.pem/key.pem?)' >&2
  exit 1
fi
echo "PASS HTTP/3 endpoint reachable (HTTP $code for a plain GET; use the browser snippet for a real WebTransport session)"
