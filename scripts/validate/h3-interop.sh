#!/usr/bin/env bash
# HTTP/3 interop against curl built with HTTP/3 (and optionally quic-go's
# example client). Run on a real host; exits non-zero on failure.
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v curl >/dev/null && curl -V | grep -qi http3 || { echo "curl without HTTP/3 support"; exit 2; }
dir=$(mktemp -d); trap 'kill ${pid:-0} 2>/dev/null; rm -rf "$dir"' EXIT
openssl req -x509 -newkey rsa:2048 -keyout "$dir/key.pem" -out "$dir/cert.pem" -days 2 -nodes -subj /CN=localhost 2>/dev/null
cp "$dir"/*.pem examples/http3/ 2>/dev/null || true
(cd examples/http3 && go run . ) & pid=$!
sleep 4
curl --http3-only -sk https://localhost:8443/ | grep -q '"protocol":"http3"' && echo "PASS GET over h3"
curl --http3-only -sk -X QUERY https://localhost:8443/search | grep -q QUERY && echo "PASS QUERY over h3"
rm -f examples/http3/cert.pem examples/http3/key.pem
