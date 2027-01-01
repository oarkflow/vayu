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
minimal parsing, per-worker latency slices, staggered ramp, redialing workers,
warmup on the same connections) and reports each shape separately: text, json, param
(`/users/42`), echo (JSON bind+encode), secured. Warmup 0.7s per shape,
rotating server order per round. Report medians and spread; shared-VM
numbers are directional — rerun on the target machine before quoting.

No framework middleware or logging is enabled for the plain shapes. The
secured shape enables exactly one auth middleware per server (below).

## Run

```bash
cd bench
SHORT=1 SERVER_GOMAXPROCS=5 LOAD_GOMAXPROCS=5 ./run.sh   # ~9-10min deciding sweep
./run.sh                                                  # full sweep (~50min at 10s/5runs/4 conc)
```

Paste ONLY the `=== SUMMARY ===` block printed at the end (valid-leg
medians, winner per shape, spread, invalid counts).

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `SHORT` | (off) | `1` = c50/200/500, 5s, 3 runs, text/json/param/secured (~9-10min); explicit vars win |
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
  shape=secured concurrency=200 achieved_concurrency=200 requests=… errors=0 dial_errors=0 io_errors=0 status_errors=0 rps=… p50=… p95=… p99=… load_cpu_s=… load_cpu_cores=… load_gomaxprocs=… validity=VALID
```

A shape that reports errors (e.g. a server dropping connections at high
concurrency) does not abort the sweep; the script finishes all levels,
prints a warning, and exits nonzero. `dial_errors` / `io_errors` /
`status_errors` break the error count down.

**Validity (v7.3.5):** workers redial with jittered backoff on
dial/io error (target concurrency recovers; errors counted),
ramp is staggered, warmup runs on the same connections, and
`achieved_mean` is the time-weighted mean active workers. A leg is
`validity=INVALID` only when `error_rate > 0.1%` or
`achieved_mean < 90%` of target. INVALID legs are excluded from
summary medians and counted there.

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

That fh drop reproduced on Sujit's Mac (c200: `io_errors=100` every
shape; c500: `io_errors=400` every shape) and is now root-caused and
fixed in the bench config — see "Fairness audit" below. Pre-fix fh
legs above 100 concurrency ran at ~100 achieved concurrency and are
INVALID for ranking; a rerun with the fixed config is required for
valid c200/c500 numbers.

## Fairness audit

Audited 2026-12-31 after Sujit's Mac sweep showed fh dropping exactly
100 of 200 (and 400 of 500) keep-alive connections per shape while
Vayu/Fiber held theirs — a bench-config fairness defect, not a server
result. What each side now runs, and the asymmetries that remain:

### Connection limits (equalized)

All bench load originates from 127.0.0.1, so per-IP caps bind exactly
like global caps. Every bench server now has an explicit
10,000-connection ceiling, far above the 500-conn sweep top:

| | Config in bench | Default if unset | Source |
|---|---|---|---|
| Vayu | `MaxConns: 10_000`, `MaxConnsPerIP: 10_000`, `ListenBacklog: 4096`, `Acceptors: 1` per cell | both unlimited (`0`) outside `Hardened` (100,000 global under Hardened) | `conn_limits.go`, `vayu.go` Config |
| fh v0.0.39 | `fh.WithMaxConnections(10_000)`, `fh.WithMaxConnectionsPerIP(10_000)` | global 10,000, **per-IP 100** | fh `app.go` `defaultConfig`; `compliance.go` `applyComplianceDefaults` |
| Fiber v3.8.0 | `fiber.Config{Concurrency: 10_000}` | 256×1024 | Fiber `app.go` `DefaultConcurrency`; fasthttp v1.83.0 `server.go` `DefaultConcurrency` |

The fh trap: `fh.New()` defaults `Mode` to `ModeProduction`, and
`applyComplianceDefaults` then sets `MaxConnectionsPerIP = 100` when
unset (the field comment only mentions `SecureByDefault`, which also
caps it at 100). With all load from one loopback IP, fh silently
served ~100 concurrent connections and dropped the rest
(`io_errors=100` at c200, p50 1.17ms vs Vayu/Fiber 2.35ms — half the
concurrency, half the queueing). An explicit positive
`WithMaxConnectionsPerIP` overrides the default. Vayu's admission
check is accept-time only and its bench engine is already
`Reactor: "goroutine"` with `Cells: -1` (SO_REUSEPORT cells =
GOMAXPROCS since v7.3.6; previously NumCPU, which ran 10 cells
under SERVER_GOMAXPROCS=5 on a 10-core Mac), so pinning its caps
changes no request path. One acceptor per cell: cells already
parallelize accept; the v7.3.5 bench pin of 4 acceptors/cell
(40 parked accept goroutines at GOMAXPROCS=5/NumCPU=10) measured
~6% below acc1/cells1 on text c50 in the v7.3.6 VM A/B. Fiber has no
per-IP cap in this config; `Concurrency` is its global ceiling.

### Listen backlog (v7.3.5)

Vayu previously inherited the OS backlog via net.Listen (darwin
`kern.ipc.somaxconn` default 128) while fh's kernel defaults to
backlog 4096 and Fiber/tcplisten requests somaxconn. Vayu now
defaults `Config.ListenBacklog` to 1024 (bench pins 4096, matching
fh); the kernel may still cap the queue at somaxconn — on darwin
`sudo sysctl -w kern.ipc.somaxconn=4096` raises it for all three
servers equally. The load generator's staggered ramp + redial
makes legs robust either way.

### Handler payload types (identical bodies, idiomatic types)

Handlers/payloads are unchanged by the fairness fix. Response bodies
are byte-identical; the Go value handed to each framework's JSON
encoder is each framework's idiomatic type, which is itself part of
what is being measured — do not read these as identical encoder work:

| Shape | Vayu | fh | Fiber |
|---|---|---|---|
| text | `SendString` | `SendString` | `SendString` |
| json, param | `vayu.Map` (`map[string]any`, dedicated Map encoder) | `map[string]string` | `map[string]string` |
| query (not in default shapes) | `vayu.Map` | `map[string]string` | `fiber.Map` (`map[string]any`) |
| echo | bind struct, reply `vayu.Map` | `BodyParser` struct, reply `map[string]any` | `Bind().JSON` struct, reply `fiber.Map` |
| secured | `vayu.Map{"secured": true}` | `map[string]bool` | `map[string]bool` |
| json/large (not in default shapes) | nested `vayu.Map` | nested `map[string]any` | nested `fiber.Map` |

### Auth asymmetry (secured shape)

Not equal work, by design — see "Secured shape" below. Vayu verifies
an attenuated, bound, expiring, revocable Kavach cap (~221-byte
header, reusable within expiry in this bench, not single-use);
fh/Fiber constant-time-compare a static ambient bearer token
(58-byte header, no expiry/scope/revocation). Rank secured only as
own-plain overhead or as cost of the stronger guarantee.

### GOMAXPROCS, keep-alive, transport

- `SERVER_GOMAXPROCS` / `LOAD_GOMAXPROCS` unset → Go default
  (= NumCPU) for every server and the load generator alike; set →
  the same value for all three servers, printed in the environment
  header, with `load_gomaxprocs=` on every result line. Partitioning
  (e.g. 5/5 on a 10-core Mac) is the recommended co-located setup.
- Keep-alive: raw HTTP/1.1, one connection per worker, no
  `Connection: close`, all workers dialed before the measured clock,
  0.7s warmup on fresh connections per shape. No TLS, loopback only.
- Server order rotates per round; each server restarts per round.
- Shape order rotates by round+server position (v7.3.6) so no
  shape always eats the cold-server ramp or always runs warm.
- Versions: fh `v0.0.39`, Fiber `v3.8.0` on fasthttp `v1.83.0`,
  Vayu local checkout; Go version printed in the environment header.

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
- GoFiber: `github.com/gofiber/fiber/v3 v3.8.0` (fasthttp `v1.83.0`)

For meaningful comparisons, run on dedicated hardware, report CPU, Go
version, GOMAXPROCS split, kernel, concurrency level, and all rounds.
Shared machines and noisy CI runners can materially change absolute
results.
