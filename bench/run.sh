#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# SHORT=1: ~9-10min deciding sweep (c50/200/500, 5s, 3 runs,
# text/json/param/secured). Explicit vars always win over SHORT.
if [[ "${SHORT:-}" == "1" ]]; then
	duration="${DURATION:-5s}"
	concurrency="${CONCURRENCY:-50,200,500}"
	runs="${runs:-${RUNS:-3}}"
	shapes="${SHAPES:-text json param secured}"
else
	duration="${DURATION:-10s}"
fi
# CONCURRENCY: single value (back-compat, default 50) or comma sweep,
# e.g. CONCURRENCY=10,50,200,500
concurrency="${concurrency:-${CONCURRENCY:-50}}"
runs="${runs:-${RUNS:-3}}"
shapes="${shapes:-${SHAPES:-text json param echo secured}}"
server_gomaxprocs="${SERVER_GOMAXPROCS:-}"
load_gomaxprocs="${LOAD_GOMAXPROCS:-}"
vayu_port="${VAYU_PORT:-28081}"
fh_port="${FH_PORT:-28082}"
gofiber_port="${GOFIBER_PORT:-28083}"

concurrency="${concurrency// /}"
if ! [[ "$concurrency" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
	echo "CONCURRENCY must be a number or comma list, e.g. 50 or 10,50,200,500 (got: $concurrency)" >&2
	exit 2
fi
for v in "$server_gomaxprocs" "$load_gomaxprocs"; do
	if [[ -n "$v" && ! "$v" =~ ^[0-9]+$ ]]; then
		echo "SERVER_GOMAXPROCS / LOAD_GOMAXPROCS must be integers (got: $v)" >&2
		exit 2
	fi
done

# 500 keep-alive conns per side needs fds on both server and load gen
# (same shell limit is inherited by both). Raise the soft limit if the
# hard limit permits; report what we actually got.
for n in 65536 16384 8192; do
	if ulimit -n "$n" 2>/dev/null; then break; fi
done

failures=0
invalid=0
workdir=$(mktemp -d)
server_pid=""
cleanup() {
	if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; fi
	rm -rf "$workdir"
}
trap cleanup EXIT
go build -o "$workdir/vayu" ./cmd/vayu
go build -o "$workdir/fh" ./cmd/fh
go build -o "$workdir/gofiber" ./cmd/gofiber
go build -o "$workdir/load" ./cmd/load
go build -o "$workdir/summary" ./cmd/summary
results="$workdir/results.txt"
: >"$results"

run_server() {
	local name="$1"
	local binary="$2"
	local addr="$3"
	local url="$4"
	local conc="$5"
	local auth_file="$workdir/$name-auth.txt"
	rm -f "$auth_file"

	if [[ -n "$server_gomaxprocs" ]]; then
		GOMAXPROCS="$server_gomaxprocs" "$binary" -addr "$addr" -auth-file "$auth_file" >"$workdir/$name-bench.log" 2>&1 &
	else
		"$binary" -addr "$addr" -auth-file "$auth_file" >"$workdir/$name-bench.log" 2>&1 &
	fi
	server_pid=$!

	local up=""
	for _ in $(seq 1 100); do
		if curl -fsS "$url/text" >/dev/null 2>&1; then
			up=1
			break
		fi
		sleep 0.05
	done
	if [[ -z "$up" ]] || ! kill -0 "$server_pid" 2>/dev/null; then
		# Also catches "port already in use": /text answering from a
		# stale server while ours died on bind must not pass.
		echo "$name failed to start; log:" >&2
		cat "$workdir/$name-bench.log" >&2
		exit 1
	fi
	# Secured shape must actually authenticate before we measure it.
	local auth_header=""
	if [[ -f "$auth_file" ]]; then
		auth_header=$(cat "$auth_file")
		if ! curl -fsS -H "$auth_header" "$url/secured" >/dev/null; then
			echo "$name /secured did not accept its bench credential; log:" >&2
			cat "$workdir/$name-bench.log" >&2
			exit 1
		fi
	fi

	echo "server=$name concurrency=$conc"
	echo "server=$name concurrency=$conc" >>"$results"
	# Rotate shape order by round+server position (shape_offset set
	# by the caller) so no shape always runs first on a cold server
	# or last on a warm one — first-shape legs otherwise eat the
	# frequency/GC ramp for every server, unevenly.
	local shape_arr=($shapes)
	local n_shapes=${#shape_arr[@]}
	local shape_order=()
	for ((k = 0; k < n_shapes; k++)); do
		shape_order+=("${shape_arr[$(((k + shape_offset) % n_shapes))]}")
	done
	local shape
	for shape in "${shape_order[@]}"; do
		# Credential header only on the secured shape; plain shapes stay
		# byte-identical to the pre-secured bench.
		local shape_header=""
		if [[ "$shape" == "secured" ]]; then shape_header="$auth_header"; fi
		# A shape with errors (e.g. a server dropping connections at high
		# concurrency) is a result, not a reason to abort the whole sweep:
		# record it, keep going, exit nonzero at the end. Legs the load
		# generator marks validity=INVALID (errors>0 or achieved
		# concurrency <90% of target) are counted separately and called
		# out in the summary: they must not enter any ranking.
		local leg_out leg_rc=0
		if [[ -n "$load_gomaxprocs" ]]; then
			leg_out=$(GOMAXPROCS="$load_gomaxprocs" "$workdir/load" -addr "${url#http://}" -shape "$shape" \
				-duration "$duration" -concurrency "$conc" -header "$shape_header") || leg_rc=$?
		else
			leg_out=$("$workdir/load" -addr "${url#http://}" -shape "$shape" \
				-duration "$duration" -concurrency "$conc" -header "$shape_header") || leg_rc=$?
		fi
		echo "  $leg_out"
		echo "  $leg_out" >>"$results"
		if [[ "$leg_out" == *"validity=INVALID"* ]]; then
			invalid=$((invalid + 1))
			echo "  *** INVALID leg (server=$name shape=$shape concurrency=$conc): error_rate>0.1% or achieved <90% — DO NOT RANK ***" >&2
		fi
		if ((leg_rc != 0)); then failures=$((failures + 1)); fi
	done

	kill "$server_pid" 2>/dev/null || true
	wait "$server_pid" 2>/dev/null || true
	server_pid=""
}

echo "Environment:"
echo "  go=$(go version)"
echo "  duration=$duration concurrency=$concurrency runs=$runs shapes=$shapes"
echo "  server_gomaxprocs=${server_gomaxprocs:-default} load_gomaxprocs=${load_gomaxprocs:-default}"
echo "  cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown) fd_limit=$(ulimit -n)"
echo "  load-bound check: if load_cpu_cores approaches load_gomaxprocs (or cpus when unset),"
echo "  the load generator is the ceiling — rps is then a floor for all servers, not a ranking."
echo "  validity: legs with error_rate>0.1% or time-weighted achieved <90% of target are marked"
echo "  validity=INVALID and counted in the summary — never rank an INVALID leg."
echo

IFS=',' read -ra conc_list <<<"$concurrency"
for conc in "${conc_list[@]}"; do
	for i in $(seq 1 "$runs"); do
		# Rotate server order every round (and offset by sweep position
		# implicitly via round parity) so no server always runs first.
		order=(vayu fh gofiber)
		if ((i % 2 == 0)); then
			order=(gofiber fh vayu)
		fi
		echo "Round $i concurrency=$conc"
		server_idx=0
		for name in "${order[@]}"; do
			shape_offset=$((i + server_idx))
			server_idx=$((server_idx + 1))
			case "$name" in
				vayu) run_server vayu "$workdir/vayu" "127.0.0.1:$vayu_port" "http://127.0.0.1:$vayu_port" "$conc" ;;
				fh) run_server fh "$workdir/fh" "127.0.0.1:$fh_port" "http://127.0.0.1:$fh_port" "$conc" ;;
				gofiber) run_server gofiber "$workdir/gofiber" "127.0.0.1:$gofiber_port" "http://127.0.0.1:$gofiber_port" "$conc" ;;
			esac
		done
	done
done

"$workdir/summary" <"$results"
echo "Paste ONLY the SUMMARY block above."
if ((invalid > 0)); then
	echo "WARNING: $invalid INVALID leg(s) (error_rate>0.1% or achieved <90% of target)." >&2
	echo "WARNING: INVALID legs ran at reduced/unequal concurrency — exclude them from any ranking or median." >&2
fi
if ((failures > 0)); then
	echo "WARNING: $failures shape run(s) reported errors (see errors= above); sweep completed." >&2
	exit 1
fi
