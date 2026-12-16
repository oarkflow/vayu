#!/usr/bin/env bash
# Verify HTTPS health/root and confirm admin routes reject missing credentials.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=https://127.0.0.1:8443
require_command curl

http_check GET /healthz 200 '' --insecure
http_check GET / 200 '"status":"ok"' --insecure
http_check GET /admin/healthz 401 '' --insecure
if [[ -n "${ADMIN_TOKEN:-}" ]]; then
  http_check GET /admin/methods 200 '' --insecure -H "Authorization: Bearer $ADMIN_TOKEN"
else
  echo 'SKIP authenticated admin success: set ADMIN_TOKEN to the same value used by the server.'
fi
echo 'Production HTTPS smoke checks passed.'
