#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

duration="${DURATION:-10s}"
concurrency="${CONCURRENCY:-50}"
runs="${RUNS:-3}"
vayu_port="${VAYU_PORT:-28081}"
fh_port="${FH_PORT:-28082}"
gofiber_port="${GOFIBER_PORT:-28083}"

go build -o /tmp/vayu-bench-vayu ./cmd/vayu
go build -o /tmp/vayu-bench-fh ./cmd/fh
go build -o /tmp/vayu-bench-gofiber ./cmd/gofiber
go build -o /tmp/vayu-bench-load ./cmd/load

run_server() {
	local name="$1"
	local binary="$2"
	local addr="$3"
	local url="$4"
	local port_pid=""

	"$binary" -addr "$addr" >/tmp/"$name"-bench.log 2>&1 &
	port_pid=$!

	for _ in $(seq 1 100); do
		if curl -fsS "$url/text" >/dev/null 2>&1; then
			break
		fi
		sleep 0.05
	done

	echo "$name"
	/tmp/vayu-bench-load -url "$url" -duration "$duration" -concurrency "$concurrency"

	kill "$port_pid"
	wait "$port_pid" 2>/dev/null || true
	trap - EXIT
}

echo "Environment:"
echo "  go=$(go version)"
echo "  duration=$duration concurrency=$concurrency runs=$runs"
echo "  cpus=$(getconf _NPROCESSORS_ONLN)"
echo

for i in $(seq 1 "$runs"); do
	order=(vayu fh gofiber)
	if (( i % 2 == 0)); then
		order=(gofiber fh vayu)
	fi
	echo "Round $i"
	for name in "${order[@]}"; do
		case "$name" in
			vayu) run_server vayu /tmp/vayu-bench-vayu "127.0.0.1:$vayu_port" "http://127.0.0.1:$vayu_port" ;;
			fh) run_server fh /tmp/vayu-bench-fh "127.0.0.1:$fh_port" "http://127.0.0.1:$fh_port" ;;
			gofiber) run_server gofiber /tmp/vayu-bench-gofiber "127.0.0.1:$gofiber_port" "http://127.0.0.1:$gofiber_port" ;;
		esac
	done
done
