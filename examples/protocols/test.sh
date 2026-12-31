#!/usr/bin/env bash
# Assert the protocols example's HTTP surface (stream echo + DoH). MQTT and
# CoAP need protocol clients; the commands are printed at the end.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8086
require_command curl
http_check POST /echo-stream 200 'stream-data' --data-binary 'stream-data'
# DoH: base64url query for example.com A; expect a non-empty DNS response.
size=$(curl -s --max-time 8 -o /dev/null -w '%{size_download}:%{http_code}' \
  "$BASE/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE")
case "$size" in
  0:*|*:000) echo "FAIL GET /dns-query: empty or failed response ($size)" >&2; exit 1 ;;
  *:200) echo "PASS GET /dns-query -> HTTP 200 (${size%%:*} bytes of DNS wire format)" ;;
  *) echo "FAIL GET /dns-query: unexpected result $size" >&2; exit 1 ;;
esac
echo "MQTT: mosquitto_sub -h 127.0.0.1 -t 'sensors/+/temp' -q 1"
echo "      mosquitto_pub -h 127.0.0.1 -t 'sensors/kitchen/temp' -m 21.5 -q 1"
echo "CoAP: coap-client -m get coap://127.0.0.1:5683/sensors/temp"
echo 'Protocols smoke checks passed.'
