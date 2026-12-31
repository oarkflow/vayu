#!/usr/bin/env bash
# Assert the exchange example's HTTP surface: one handler serving ingest,
# streaming upload and the retained route.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8080
require_command curl
http_check POST /sensors/temp 200 '"target":"/sensors/temp"' --data '21.5'
http_check POST /upload 200 '"bytes":5' --data-binary 'hello'
http_check GET /retained 200 'ok'
echo 'Exchange smoke checks passed.'
