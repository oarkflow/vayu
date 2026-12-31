# HTTP Framework Benchmark

This benchmark compares Vayu, FH, and GoFiber v3 using the same endpoints:

- `GET /text`: plain text response
- `GET /json`: static JSON object
- `GET /users/:id`: parameter extraction plus JSON response
- `GET /json/large`: nested JSON response (50 objects with a nested address and a tags array)
- `GET /query`: query-string parsing plus JSON response
- `POST /echo`: JSON body decode (bind) and re-encode
- `GET /secured`: auth-checked JSON response (`{"secured":true}` on all
  three) — see "Secured shape" below; the auth work is **not** the same
  on each server

The load generator is a raw keep-alive client (one connection per worker,
minimal parsing, per-worker latency slices, all workers connected before
the clock starts) and reports each shape separately: text, json, param
(`/users/42`), echo (JSON bind+encode), secured. Warmup 0.7s per shape,
rotating server order per round. Report medians and spread; shared-VM
numbers are directional — rerun on the target machine before quoting.

No framework middleware or logging is enabled for the plain shapes. The
secured shape enables exactly one auth middleware per server (below).

## Run

```bash
cd bench
./run.sh
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `DURATION` | `10s` | measured seconds per shape |
| `RUNS` | `3` | rounds per concurrency level |
| `CONCURRENCY` | `50` | one value, or a comma sweep: `10,50,200,500` |
| `SHAPES` | `text json param echo secured` | subset, e.g. `SHAPES=secured` |
| `SERVER_GOMAXPROCS` | (Go default) | `GOMAXPROCS` for each server process |
| `LOAD_GOMAXPROCS` | (Go default) | `GOMAXPROCS` for the load generator |
| `VAYU_PORT` / `FH_PORT` / `GOFIBER_PORT` | `28081`/`28082`/`28083` | listen ports |

The sweep iterates concurrency × rounds × servers (rotating order) ×
shapes, restarting each server per round. Every result line is
machine-parseable and carries its own `concurrency=`:

```
server=vayu concurrency=200
  shape=secured concurrency=200 achieved_concurrency=200 requests=… errors=0 dial_errors=0 io_errors=0 status_errors=0 rps=… p50=… p95=… p99=… load_cpu_s=… load_cpu_cores=… load_gomaxprocs=…
```

A shape that reports errors (e.g. a server dropping connections at high
concurrency) does not abort the sweep; the script finishes all levels,
prints a warning, and exits nonzero. `dial_errors` / `io_errors` /
`status_errors` break the error count down.

### Why sweep concurrency

At 50 co-located connections on a 10-core Mac, all three servers
compressed into 75–79k rps with p50 ≈ 630µs — that is the shared
load-generator + loopback ceiling, not a server ranking (Little's law:
50 conns ÷ 630µs ≈ 79k rps, exactly the observed plateau). Sweeping
concurrency separates the regimes:

- **Low concurrency (10):** latency-bound; p50 differences are real
  per-request cost, rps is just `concurrency / latency`.
- **Mid (50–200):** throughput should scale until a CPU saturates.
- **High (500):** queueing/scheduling behaviour; watch p95/p99 and
  errors (connection drops, resets), not just rps.

```bash
# Full sweep (Mac, 10 cores): partition cores so server and load gen
# are not fighting over the same CPUs.
DURATION=10s RUNS=5 CONCURRENCY=10,50,200,500 \
  SERVER_GOMAXPROCS=5 LOAD_GOMAXPROCS=5 ./run.sh

# Secured shape only, same sweep:
DURATION=10s RUNS=5 CONCURRENCY=10,50,200,500 SHAPES=secured \
  SERVER_GOMAXPROCS=5 LOAD_GOMAXPROCS=5 ./run.sh

# Back-compat single level (the old invocation still works):
DURATION=30s CONCURRENCY=100 RUNS=5 ./run.sh
```

Partitioning with `SERVER_GOMAXPROCS`/`LOAD_GOMAXPROCS` is a compromise:
each side gets half the machine, so absolute rps is roughly half of a
dedicated-machine run, but the comparison is no longer load-bound. The
gold standard remains an external load generator on a second machine.

### Telling whether the load generator is the ceiling

Each result line self-reports the load generator's own CPU
(`getrusage` user+sys over the measured phase):

- `load_cpu_cores` ≈ `load_gomaxprocs` (or ≈ machine cores when
  `LOAD_GOMAXPROCS` is unset) → **load-gen-bound**: rps is a floor for
  every server; do not rank servers on it. Raise `LOAD_GOMAXPROCS`,
  partition cores, or move the load gen to another machine.
- `load_cpu_cores` well below the cap, rps flat across concurrency
  levels while p50 grows linearly → server (or kernel/loopback) bound;
  that plateau is a real result.
- All three servers within a few % of each other with near-identical
  p50 at the same concurrency → suspect a shared ceiling (load gen,
  loopback, co-tenancy) before believing a tie.

`achieved_concurrency` is the peak workers simultaneously in the
request loop; if it is below `concurrency`, connections failed to
establish or were dropped (see the error breakdown).

File descriptors: 500 keep-alive connections need ≥500 fds on both the
server and the load generator. `run.sh` raises the soft `ulimit -n`
(65536 → 16384 → 8192, as the hard limit permits) and prints the
effective `fd_limit=` in the environment header. On macOS the default
soft limit is often 256 — if `fd_limit` stays below ~2× your highest
concurrency, raise it in your shell first (`ulimit -n 8192`) or the
high levels will fail with dial/io errors that say nothing about the
servers.

Observed on the shared Linux VM (4 vCPU, other work running): fh
v0.0.39 with default config dropped exactly 100 of 200 keep-alive
connections on every shape (`io_errors=100`, EOF/reset — it appears
to serve ~100 concurrent connections and drop the rest)
while Vayu and Fiber held all 200 with `errors=0`. fh defaults were
left untouched — that is competitor behaviour to report, not tune
away. Re-check on the Mac; if it reproduces there it is a real
high-concurrency result, if not it was VM co-tenancy.

## Secured shape — read the asymmetry before quoting

`GET /secured` returns the identical body `{"secured":true}` on all
three servers, and unauthenticated/wrong-credential requests get 401
on all three. The credential check behind it is deliberately each
framework's own idiomatic mechanism, and they do **not** buy the same
guarantee:

| | Vayu | fh | Fiber |
|---|---|---|---|
| Mechanism | Kavach `Require` middleware, HMAC cap verify | fh `mw/apikey` middleware | Fiber `middleware/keyauth` |
| Credential | `Authorization: Cap <token>` (~221 header bytes) | `Authorization: Bearer <token>` (58 bytes; fh's extractor doesn't strip `Bearer`, so the configured key is the full header value) | `Authorization: Bearer <token>` (58 bytes) |
| Check | parse bounded token, verify HMAC chain, fold caveats, check action/resource/tenant/audience/purpose/expiry/epoch/denylist, spend a use | constant-time compare (`hmac.Equal`) vs static key | constant-time compare (`subtle.ConstantTimeCompare`) in keyauth validator |
| Authority | attenuated: one action (`bench:secured`), one resource (`bench/secured`), tenant/audience/purpose-bound, expiry-bound, epoch-revocable, further attenuable offline | ambient: whoever holds it has whatever the route allows, until the key is rotated/redeployed | ambient: same |
| Expiry/revocation | 2h expiry; epoch bump or denylist revokes instantly | none in this config | none in this config |

Labels that must travel with any secured number:

- The bench cap is **reusable within its expiry** (`MaxUses 0`), because
  the load generator replays one credential. It is **not** a
  `max_uses=1` single-use cap; single-use would be stronger still and
  is not what is measured here.
- The bearer tokens are static bench constants with no expiry, scope,
  or revocation — the weakest credential that still counts as "auth
  middleware ran". A JWT-verifying setup would cost more; neither fh
  nor Fiber ships one in the pinned modules, so none was invented.
- The cap header is ~3.8× the bearer header bytes, so Vayu also moves
  more bytes per request on this shape.
- Therefore secured rps is **not** "the same work" across servers and
  must not be ranked as if it were. The honest readings are:
  (1) each server's secured-vs-own-plain overhead (cost of turning auth
  on), and (2) cross-server secured numbers as *cost of a stronger
  guarantee* — Vayu's number buys attenuation/expiry/revocation that
  the bearer numbers do not.

Mechanics: each bench server mints/knows its credential at startup and
writes the one header line to a file (`-auth-file`, mode 0600, in
`run.sh`'s temp dir); `run.sh` verifies `/secured` accepts it before
measuring, and passes it to the load generator (`-header`) for the
secured shape only — plain shapes stay byte-identical to the
pre-secured bench. Bench keys/tokens in the server sources are
bench-only constants, never real secrets.

## Versions

The benchmark pins:

- Vayu: local checkout
- FH: `github.com/oarkflow/fh v0.0.39`
- GoFiber: `github.com/gofiber/fiber/v3 v3.8.0`

For meaningful comparisons, run on dedicated hardware, report CPU, Go
version, GOMAXPROCS split, kernel, concurrency level, and all rounds.
Shared machines and noisy CI runners can materially change absolute
results.
