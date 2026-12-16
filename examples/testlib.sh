#!/usr/bin/env bash
# Shared assertions for example smoke tests. Each test.sh sets BASE and sources
# this file; the example server must already be running.
set -euo pipefail

http_check() {
  local method="$1" path="$2" want_status="$3" want_text="$4"
  shift 4
  local response code body
  response=$(mktemp)
  if ! code=$(curl --silent --show-error --max-time "${CURL_TIMEOUT:-8}" \
    --output "$response" --write-out '%{http_code}' \
    --request "$method" "$BASE$path" "$@"); then
    rm -f "$response"
    echo "FAIL $method $path: request failed (is the example running at $BASE?)" >&2
    return 1
  fi
  body=$(cat "$response")
  rm -f "$response"
  if [[ "$code" != "$want_status" ]]; then
    echo "FAIL $method $path: expected HTTP $want_status, got $code; body: $body" >&2
    return 1
  fi
  if [[ -n "$want_text" && "$body" != *"$want_text"* ]]; then
    echo "FAIL $method $path: response did not contain '$want_text'; body: $body" >&2
    return 1
  fi
  echo "PASS $method $path -> HTTP $code${want_text:+ (contains '$want_text')}"
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    return 1
  }
}
