#!/usr/bin/env bash
# Verify the plugin installed its route and the host app route still works.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8080
require_command curl

http_check GET / 200 'hello'
http_check GET /plugin/hello 200 '"from":"plugin"'
echo 'Plugin route installation check passed. The plugin hook also logs each response in the server terminal.'
