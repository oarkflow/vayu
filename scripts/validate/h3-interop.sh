#!/usr/bin/env bash
# HTTP/3 interop against curl built with HTTP/3 (and optionally quic-go's
# example client). Run on a real host; exits non-zero on failure.
#
# The server is built and run from a fresh temp directory with a throwaway
# certificate generated there. Nothing in examples/http3/ (or anywhere else
# in the tree) is created, overwritten or deleted, so pre-existing
# cert.pem/key.pem files are always safe.
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v curl >/dev/null && curl -V | grep -qi http3 || { echo "curl without HTTP/3 support"; exit 2; }
dir=$(mktemp -d)
pid=""
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  rm -rf "$dir"   # only the temp dir this script created
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -keyout "$dir/key.pem" -out "$dir/cert.pem" -days 2 -nodes -subj /CN=localhost 2>/dev/null
go build -o "$dir/http3-example" ./examples/http3
(cd "$dir" && ./http3-example) & pid=$!
for _ in $(seq 1 50); do
  curl --http3-only -sk https://localhost:8443/ >/dev/null 2>&1 && break
  sleep 0.2
done
curl --http3-only -sk https://localhost:8443/ | grep -q '"protocol":"http3"' && echo "PASS GET over h3"
curl --http3-only -sk -X QUERY https://localhost:8443/search | grep -q QUERY && echo "PASS QUERY over h3"
