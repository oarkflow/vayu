#!/usr/bin/env bash
# Register, use the authenticated session, then verify logout revokes access.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:3000
require_command curl
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT

http_check GET / 200 'Vayu Auth'
http_check GET /api/profile 401 ''

csrf_from() {
  local page
  page=$(curl --silent --show-error --max-time "${CURL_TIMEOUT:-8}" \
    -b "$JAR" -c "$JAR" "$BASE/$1")
  printf '%s' "$page" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p'
}

csrf=$(csrf_from register)
[[ -n "$csrf" ]] || { echo 'FAIL register page did not contain a CSRF token' >&2; exit 1; }
http_check POST /register 302 '' -b "$JAR" -c "$JAR" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "_csrf=$csrf" --data-urlencode 'name=Smoke User' \
  --data-urlencode 'email=smoke@example.test' --data-urlencode 'password=smoke1234'
http_check GET /me 200 'Hello Smoke User' -b "$JAR" -c "$JAR"
http_check GET /api/profile 200 'Smoke User' -b "$JAR" -c "$JAR"

csrf=$(csrf_from login)
[[ -n "$csrf" ]] || { echo 'FAIL login page did not contain a CSRF token' >&2; exit 1; }
http_check POST /logout 302 '' -b "$JAR" -c "$JAR" \
  -H 'Content-Type: application/x-www-form-urlencoded' --data-urlencode "_csrf=$csrf"
http_check GET /api/profile 401 '' -b "$JAR"
echo 'Auth, CSRF, session and logout checks passed.'
