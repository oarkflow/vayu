#!/bin/bash
# Handshake with OpenSSL against the running example (go run ./examples/dtls-cert).
set -u
CERT="${DTLS_CERT_OUT:-dtls-cert.pem}"
OUT=$(echo "" | timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:5685 -CAfile "$CERT" \
  -verify_hostname localhost -verify_return_error -cipher ECDHE-ECDSA-AES128-GCM-SHA256 2>&1)
echo "$OUT" | grep -q "Verification: OK" && echo "PASS certificate verified" || { echo "FAIL verification"; echo "$OUT" | tail -20; exit 1; }
echo "$OUT" | grep -q "DTLSv1.2" && echo "PASS DTLS 1.2" || { echo "FAIL version"; exit 1; }
echo "$OUT" | grep -q "ECDHE-ECDSA-AES128-GCM-SHA256" && echo "PASS cipher suite" || { echo "FAIL cipher"; exit 1; }
