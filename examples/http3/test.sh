#!/usr/bin/env bash
# HTTP/3 smoke check. Start the server after generating cert.pem/key.pem;
# curl must be built with HTTP/3 support.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=https://127.0.0.1:8443
require_command curl
if ! curl --version | grep -qi 'HTTP3'; then
  echo 'curl lacks HTTP/3 support. Rebuild/install curl with HTTP/3 (QUIC) support.' >&2
  exit 2
fi
http_check GET / 200 '"hello":"vayu"' --insecure --http3-only
http_check QUERY /search 200 '"method":"QUERY"' \
  --insecure --http3-only -H 'Content-Type: application/json' --data '{}'
echo 'HTTP/3 request and QUERY checks passed.'
