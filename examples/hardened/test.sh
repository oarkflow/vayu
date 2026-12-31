#!/usr/bin/env bash
# Check the hardened example root route reports its profile.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8090
require_command curl
http_check GET / 200 '"hardened":'
echo 'Hardened smoke checks passed.'
