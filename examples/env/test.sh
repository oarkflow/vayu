#!/usr/bin/env bash
# Verify .env-backed values, rendered template and resolved config.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:3000
EXPECTED_GREETING=${EXPECTED_GREETING:-hello-v1}
require_command curl

http_check GET / 200 "greeting=$EXPECTED_GREETING"
http_check GET /page 200 "<h1>$EXPECTED_GREETING</h1>"
http_check GET /config 200 'database'
echo 'Env/config/template checks passed. Env reload is manual: edit GREETING in .env, then repeat GET / and GET /page.'
