#!/usr/bin/env bash
# Smoke-test the automation example end to end: queue, events, UI, the BCL
# workflow catalog, every graph workflow, executions/traces and the approval
# signal. The example must be running (go run .) on :8086 (or set ADDR=:PORT for the server and BASE=http://127.0.0.1:PORT here).
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=${BASE:-http://127.0.0.1:8086}
require_command curl
JSON=(-H 'Content-Type: application/json')

echo "# UI + legacy flow"
http_check GET / 200 'Graph workflows'
http_check GET /assets/app.js 200 '/api/workflows'
http_check POST /api/orders 200 '"tier":"vip-priority"' "${JSON[@]}" --data '{"customer":"Alice","amount":150}'
http_check POST /api/jobs 200 '"queued":true' "${JSON[@]}" --data '{"task":"smoke-check"}'
http_check POST /api/events/report 200 '"emitted":"report.ready"'
http_check GET /api/state 200 'heartbeats'
http_check GET /admin/ui 200 'workflow'
http_check GET /admin/executions 200 ''

echo "# Catalog"
http_check GET /api/workflows 200 '"name":"iterator-parallel"'
http_check GET /api/workflows 200 '"name":"approval-wait"'
echo "# Graph workflows"
http_check POST /api/wf/iterator-parallel 200 '"total":55' "${JSON[@]}" --data '{}'
http_check POST /api/wf/iterator-batches 200 '"batchSizes":[3,3,1]' "${JSON[@]}" --data '{}'
http_check POST /api/wf/iterator-nested 200 '"flat":[1,4,9,16,25,36]' "${JSON[@]}" --data '{}'
http_check POST /api/wf/while-loop 200 '"n":5' "${JSON[@]}" --data '{}'
http_check POST /api/wf/repeat 200 '"k":30' "${JSON[@]}" --data '{}'
http_check POST /api/wf/fan-out-fan-in 200 '"merged"' "${JSON[@]}" --data '{}'
http_check POST /api/wf/join-all-dead-path 200 '"path":"standard"' "${JSON[@]}" --data '{"vip":false}'
http_check POST /api/wf/quorum-join 200 '"quorumReached":true' "${JSON[@]}" --data '{}'
http_check POST /api/wf/switch-router 200 '"routed":"urgent"' "${JSON[@]}" --data '{"kind":"x","urgent":true}'
http_check POST /api/wf/exclusive-gateway 200 '"tier":"gold"' "${JSON[@]}" --data '{"score":95}'
http_check POST /api/wf/retry-and-error-port 200 'failed via error port' "${JSON[@]}" --data '{"failures":9}'
http_check POST /api/wf/continue-on-error 200 '"continued":true' "${JSON[@]}" --data '{}'
http_check POST /api/wf/stop-early 200 '"before":true' "${JSON[@]}" --data '{}'
http_check POST /api/wf/data-pipeline 200 '"safeUser":{"id":1,"name":"Ada"}' "${JSON[@]}" --data '{}'
http_check POST /api/wf/sub-workflow-call 200 '"squared":49' "${JSON[@]}" --data '{"n":7}'

echo "# Data & context flow"
http_check POST /api/wf/data-flow 200 'total 150 came from vip' "${JSON[@]}" --data '{"amount":120}'
http_check GET '/api/executions?workflow=data-flow' 200 '"lineage"'
http_check GET '/api/executions?workflow=data-flow' 200 '"reason":"run_if is false"'

echo "# Idempotency"
ID="smoke-$(date +%s)-$$"
http_check POST /api/wf/dedupe 200 '"status":"processed"' "${JSON[@]}" --data "{\"id\":\"$ID\"}"
http_check POST /api/wf/dedupe 200 'duplicate ignored' "${JSON[@]}" --data "{\"id\":\"$ID\"}"

echo "# Approval (suspend + signal)"
AID="smoke-$$-$(date +%s)"
( sleep 0.4; curl -s -o /dev/null -X POST "$BASE/api/signal/approval-$AID" "${JSON[@]}" --data '{"approved":true}' ) &
http_check POST /api/wf/approval-wait 200 '"result":"approved"' "${JSON[@]}" --data "{\"id\":\"$AID\"}"
wait

echo "# Traces"
http_check GET '/api/executions?workflow=iterator-parallel' 200 '"status":"succeeded"'

echo "# Broker + Event pipeline"
http_check POST /api/wf/broker-event-pipeline 200 'broker+ws+sse' "${JSON[@]}" --data '{"task":"smoke-job","priority":"high"}'

echo "# WASM security assets & secured route gate"
http_check GET /assets/security.wasm 200 ''
http_check GET /wasm/integrity.json 200 '"wasm_sha256"'
http_check POST /api/secured/orders 401 '' "${JSON[@]}" --data '{"customer":"Eve","amount":100}'

echo "# TCPGuard business rules"
http_check POST /api/orders 403 'blocked by tcpguard' "${JSON[@]}" --data '{"customer":"Bob","amount":25000}'
http_check POST /api/orders 403 'blocked by tcpguard' "${JSON[@]}" -H 'X-Country: KP' --data '{"customer":"Charlie","amount":50}'

echo 'Automation smoke checks passed.'
