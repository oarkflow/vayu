#!/usr/bin/env bash
# Check enterprise health, metrics, OpenAPI and unauthenticated rejection.
# Start it first: cd examples/enterprise && go run .
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8080
require_command curl
http_check GET /healthz 200 ''
http_check GET /metrics 200 ''
http_check GET /openapi.json 200 'Vayu Enterprise API'
http_check GET /internal/status 401 ''
echo 'Enterprise smoke checks passed.'
