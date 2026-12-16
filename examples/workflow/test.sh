#!/usr/bin/env bash
# Check workflow auth, successful DAG execution, and JSON-workflow branching.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8083
require_command curl

http_check POST /checkout 401 'login required' \
  -H 'Content-Type: application/json' --data '{"total":42}'
http_check POST /checkout 201 '"payment":"paid"' \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer smoke-token' \
  --data '{"total":42}'
http_check POST /discount 200 '"discount":"10%"' \
  -H 'Content-Type: application/json' --data '{"amount":1200}'
http_check POST /discount 200 '"discount":"0%"' \
  -H 'Content-Type: application/json' --data '{"amount":100}'
http_check GET /admin/executions 200 ''
echo 'Workflow execution and branch checks passed.'
