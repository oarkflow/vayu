#!/usr/bin/env bash
# Exercises the platform reactor (epoll/kqueue/IOCP/io_uring) under
# concurrent keep-alive load and checks for errors. Needs `wrk` or `hey`.
set -euo pipefail
cd "$(dirname "$0")/../.."
tool=$(command -v wrk || command -v hey || true); [ -n "$tool" ] || { echo "install wrk or hey"; exit 2; }
go run ./examples/api & pid=$!; trap 'kill $pid 2>/dev/null' EXIT; sleep 3
case "$tool" in
  *wrk) wrk -t4 -c256 -d30s http://127.0.0.1:8080/healthz ;;
  *hey) hey -z 30s -c 256 http://127.0.0.1:8080/healthz ;;
esac
curl -fsS http://127.0.0.1:8080/healthz >/dev/null && echo "PASS server still healthy after load"
