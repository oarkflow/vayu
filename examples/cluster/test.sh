#!/usr/bin/env bash
# The cluster example is a short program, not a server: it wires the lease
# store, owner table and outbox, processes one event and exits. This script
# runs it and asserts on its output.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(go run ./examples/cluster)
echo "$out"
grep -q 'processed evt-1 on partition orders-p0' <<<"$out" || { echo 'FAIL: outbox event not processed' >&2; exit 1; }
grep -q 'cluster example wired; preferred owner for tenant-42:' <<<"$out" || { echo 'FAIL: owner resolution missing' >&2; exit 1; }
echo 'PASS cluster example processed its outbox event and resolved an owner'
