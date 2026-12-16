#!/usr/bin/env bash
# Smoke-check typed routes, GraphQL, MCP, discovery, observability and errors.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:3000
require_command curl

http_check GET / 200 '"hello":"vayu"'
http_check POST /users 200 '"email":"smoke@example.com"' \
  -H 'Content-Type: application/json' \
  --data '{"name":"Smoke User","email":"smoke@example.com"}'
http_check GET /admin 401 ''
http_check GET /boom 404 'demo error'
http_check GET /search 200 '"title":"Go"'
http_check POST /graphql 200 'world' -H 'Content-Type: application/json' \
  --data '{"query":"{ hello }"}'
http_check GET /.well-known/vayu 200 'routes'
http_check POST /mcp 200 'tools' -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
http_check GET /metrics 200 ''
http_check GET /healthz 200 ''
http_check GET /sdk.ts 200 'function'
http_check GET /sbom 200 'components'
echo 'All-features HTTP smoke checks passed. Session persistence and room broadcast need multi-request clients.'
