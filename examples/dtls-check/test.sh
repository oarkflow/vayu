#!/usr/bin/env bash
# DTLS 1.2 PSK handshake against the running example
# (go run ./examples/dtls-check) using OpenSSL as an independent client.
set -euo pipefail
require() { command -v "$1" >/dev/null 2>&1 || { echo "Missing required command: $1" >&2; exit 1; }; }
require openssl
OUT=$(echo "" | timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:5684 \
  -psk 30313233343536373839616263646566 \
  -psk_identity device-1 -cipher PSK-AES128-GCM-SHA256 2>&1) || true
echo "$OUT" | grep -q 'DTLSv1.2' || { echo 'FAIL: no DTLSv1.2 handshake'; echo "$OUT" | tail -20; exit 1; }
echo 'PASS DTLS 1.2 handshake'
echo "$OUT" | grep -q 'PSK-AES128-GCM-SHA256' || { echo 'FAIL: unexpected cipher'; echo "$OUT" | tail -20; exit 1; }
echo 'PASS PSK-AES128-GCM-SHA256 cipher suite'
