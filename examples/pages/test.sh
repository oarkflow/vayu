#!/usr/bin/env bash
# Check rendered page content and valid/invalid subscription submissions.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8081
require_command curl

http_check GET / 200 'Vayu Pages'
http_check GET / 200 'rendered by Vayu page engine'
http_check POST /subscribe 302 '' -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'email=smoke@example.test'
http_check POST /subscribe 422 'email required' \
  -H 'Content-Type: application/x-www-form-urlencoded' --data ''
echo 'Page rendering and subscription checks passed.'
