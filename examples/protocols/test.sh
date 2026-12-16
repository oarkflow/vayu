#!/usr/bin/env bash
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8086}"
echo "== stream echo =="
curl -s -X POST --data-binary 'stream-data' "$BASE/echo-stream"; echo
echo "== DoH (base64url query) =="
curl -s "$BASE/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" | od -c | head -2
echo "MQTT: mosquitto_sub -h 127.0.0.1 -t 'sensors/+/temp' -q 1"
echo "      mosquitto_pub -h 127.0.0.1 -t 'sensors/kitchen/temp' -m 21.5 -q 1"
echo "CoAP: coap-client -m get coap://127.0.0.1:5683/sensors/temp"
