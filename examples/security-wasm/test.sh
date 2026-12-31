#!/usr/bin/env bash
# Check health plus the typed /orders validation paths.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8080
require_command curl
http_check GET /healthz 200 ''
http_check POST /orders 200 '' -H 'Content-Type: application/json' \
  --data '{"item":"keyboard","amount":149.5}'
http_check POST /orders 422 '' -H 'Content-Type: application/json' \
  -H 'Accept: application/problem+json' --data '{"item":"","amount":-5}'
echo 'Security/WASM smoke checks passed.'
