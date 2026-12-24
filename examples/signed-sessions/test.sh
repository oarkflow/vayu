#!/usr/bin/env bash
# Check signature replay protection (via the Go client mode) and the absolute
# session TTL (3s in this example; the script waits 4s).
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8088
require_command curl
require_command go

(cd "$(dirname "$0")" && go run . -client)

jar=$(mktemp)
trap 'rm -f "$jar"' EXIT
http_check GET /visits 200 '"visits":1' -c "$jar" -b "$jar"
http_check GET /visits 200 '"visits":2' -c "$jar" -b "$jar"
sleep 4
http_check GET /visits 200 '"visits":1' -c "$jar" -b "$jar"
echo 'signed-sessions smoke checks passed.'
