# HTTP Framework Benchmark

This benchmark compares Vayu, FH, and GoFiber v3 using the same endpoints:

- `GET /text`: plain text response
- `GET /json`: static JSON object
- `GET /users/:id`: parameter extraction plus JSON response
- `GET /json/large`: nested JSON response (50 objects with a nested address and a tags array)
- `GET /query`: query-string parsing plus JSON response
- `POST /echo`: JSON body decode (bind) and re-encode

The load generator cycles through all six requests per worker, so the
reported numbers are a blended throughput across small and larger payloads,
param extraction, query parsing, and JSON body binding rather than a single
best-case route.

The comparison is a full-server, keep-alive workload. The load generator uses
the Go standard library and records throughput, errors, and p50/p95/p99/max
latency. No framework middleware or logging is enabled for the benchmark.

## Run

```bash
cd bench
./run.sh
```

Tune the workload with environment variables:

```bash
DURATION=30s CONCURRENCY=100 RUNS=5 ./run.sh
```

Ports default to `28081`, `28082`, and `28083`. Override them if needed:

```bash
VAYU_PORT=38101 FH_PORT=38102 GOFIBER_PORT=38103 ./run.sh
```

The script builds all servers and the load generator, warms each server, runs
the frameworks in alternating order, and starts each framework on an isolated
loopback port.

## Versions

The benchmark pins:

- Vayu: local checkout
- FH: `github.com/oarkflow/fh v0.0.39`
- GoFiber: `github.com/gofiber/fiber/v3 v3.8.0`

For meaningful comparisons, run on dedicated hardware, report CPU, Go version,
GOMAXPROCS, kernel, and all three runs. Shared machines and noisy CI runners
can materially change absolute results.
