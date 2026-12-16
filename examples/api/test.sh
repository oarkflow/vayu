#!/usr/bin/env bash
# Check API route status, typed path parsing, body binding and OpenAPI output.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8080
require_command curl

http_check GET / 200 'Hello, Vayu!'
http_check GET /healthz 200 ''
http_check GET /api/v1/users/1 200 '"name":"Sujit"'
http_check GET /api/v1/users/999 404 'user not found'
http_check POST /api/v1/users 201 '"name":"Smoke User"' \
  -H 'Content-Type: application/json' --data '{"name":"Smoke User"}'
http_check QUERY /search 200 '"results":[]' \
  -H 'Content-Type: application/json' --data '{"term":"vayu"}'
http_check EXCHANGE /swap 200 '"exchanged"' \
  -H 'Content-Type: application/json' --data '{"value":1}'
http_check GET /openapi.json 200 '3.1.0'
echo 'API smoke checks passed.'
