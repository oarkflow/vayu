#!/usr/bin/env bash
# Publish a queue job and check the workflow editor/trace endpoints respond.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8086
require_command curl

http_check POST /jobs 200 '"queued":true' \
  -H 'Content-Type: application/json' --data '{"task":"smoke-check"}'
http_check GET /admin/ui 200 'workflow'
http_check GET /admin/executions 200 ''
echo 'Automation smoke checks passed. The queue consumer logs the job in the server terminal.'
