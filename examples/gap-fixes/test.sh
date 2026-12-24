#!/usr/bin/env bash
# Check v7.2.0 additions: optional params, constraints, custom 404/405 inside
# global middleware, host allowlist, secure headers, handler timeout, head
# handler, hashed basic auth. The /secure group is rate limited to 5 requests
# per minute per IP and this script uses 2, so wait a minute or restart the
# server before running it more than twice in a row.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8087
require_command curl

http_check GET /files 200 '(all)'
http_check GET /files/report 200 '"file":"report"'
http_check GET /n/42 200 '"uint":"42"'
http_check GET /n/-1 404 'no such route'
http_check GET /code/ab12 200 '"code":"ab12"'
http_check GET /code/a-b 404 'no such route'
http_check GET /price/9.5 200 '"price":"9.5"'
http_check GET /id/123e4567-e89b-12d3-a456-426614174000 200 '"uuid"'
http_check GET /id/zzzzzzzz-e89b-12d3-a456-426614174000 404 'no such route'
http_check GET /year/2024 200 '"year":"2024"'
http_check GET /year/1850 404 'no such route'
http_check POST /tls 405 'method not allowed'
http_check GET /slow 504 'handler timeout'
http_check GET /tls 200 '"tls":false'
http_check GET /tls 403 '' -H 'Host: evil.com'
http_check GET /tls 200 '"tls":false' -H 'Host: a.example.test'
http_check GET /tls 403 '' -H 'X-Blocked: 1'
http_check GET /secure/ 401 '' -u admin:wrong
http_check GET /secure/ 200 '"ok":true' -u admin:s3cret

# Global middleware and secure defaults apply to the custom 404 too.
headers=$(curl -s -D - -o /dev/null "$BASE/nope")
[[ "$headers" == *[Xx]-[Rr]equest-[Ii]d:* ]] || { echo "FAIL 404 missing X-Request-Id" >&2; exit 1; }
[[ "$headers" == *[Xx]-[Cc]ontent-[Tt]ype-[Oo]ptions:* ]] || { echo "FAIL 404 missing nosniff header" >&2; exit 1; }
echo 'PASS 404 carries X-Request-Id and secure default headers'
echo 'gap-fixes smoke checks passed.'
