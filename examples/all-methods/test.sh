#!/usr/bin/env bash
# Exercise registered methods and confirm the handler receives each method.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8084
require_command curl

for method in GET POST PUT PATCH DELETE QUERY EXCHANGE FROBNICATE; do
  http_check "$method" /echo 200 "\"method\":\"$method\"" \
    -H 'Content-Type: application/json' --data '{"smoke":true}'
done
http_check GET /admin/methods 200 'QUERY'
echo 'CONNECT is a tunnel protocol; test it separately with: curl -v -x http://127.0.0.1:8084 https://example.com/'
