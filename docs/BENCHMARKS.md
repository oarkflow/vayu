# Benchmarks

## v8.1: after the security hardening (Apple M-series, 10 cores, loopback)

Harness: `bench/run.sh` (JSON GET `/`, 50 keep-alive connections, 8 s, 4
alternating rounds; load generator and servers on the same machine).

| Framework | mean req/s | p99 |
|---|---|---|
| fh (oarkflow) | ~90,400 | ~3.0 ms |
| **Vayu** | **~85,200** | ~3.1 ms |
| Fiber v3.8.0 | ~64,400 | ~5.6 ms |

Same-binary A/B against the pre-hardening code (rotated order, 5 rounds):
orig ~84.0k vs current ~81.1k req/s, within run-to-run noise (the
variance between identical runs here is +/-5%). An earlier iteration of the
header-timeout change cost ~7% (a per-request `Peek`); it was replaced by a
reader wrapper that adds no per-request syscalls.

Profiles (rotated A/B, 6 rounds, same binary layout, JSON GET, goroutine
transport): original pre-hardening code ~83.4k req/s, current default
(lean) ~85.3k, `Hardened: true` ~81.5k (about 4-5% below lean). Hardening
is opt-in; the default path allocates nothing extra per request (head arena
is reused per connection).

Caveats: single machine, load generator competing for the same CPUs, one
workload, goroutine transport. Not a statement about other hardware, TLS,
HTTP/2/3, large payloads or latency under saturation. Run `bench/run.sh` on
dedicated hardware before quoting numbers.

## v2.3.0: vayu/json vs encoding/json (all wins)

| Benchmark | vayu/json | stdlib | allocs |
|---|---|---|---|
| Marshal struct | 998 ns | 1508 ns | 3 / 7 |
| Marshal map | 367 ns | 1105 ns | 2 / 8 |
| Unmarshal struct | 2024 ns | 3921 ns | 17 / 17 |
| Unmarshal any | 1019 ns | 2158 ns | 14 / 19 |

## v2.2.0: vayu/json vs encoding/json

| Benchmark | vayu/json | stdlib | allocs (vayu/stdlib) |
|---|---|---|---|
| Marshal struct | 1066 ns | 1621 ns | 3 / 7 |
| MarshalAppend struct | 973 ns | — | 2 |
| Marshal map | 401 ns | 954 ns | 2 / 8 |
| Unmarshal struct | 2601 ns | 3968 ns | 27 / 17 |
| Unmarshal any | 1994 ns | 1990 ns | 23 / 19 |

## v2.1.0: zero allocations

| Benchmark | ns/op | B/op | allocs |
|---|---|---|---|
| Router static | 43 | 0 | 0 |
| Router param | 198 | 0 | 0 |
| Static text dispatch | 135 | 0 | 0 |
| Static JSONBuilder dispatch | 194 | 0 | 0 |
| Param JSONBuilder dispatch | 308 | 0 | 0 |
| Reactor parse | 482 | 0 | 0 |
| Full cycle parse+dispatch+write | ~1035 | 0 | 0 |
| Static JSON Map (user Map alloc) | ~495 | 336 | 2 |

Full-server vs Fiber v3.0.0 (JSON GET /, 50 workers, same VM,
alternating): Vayu 17,005 / 16,188 req/s; Fiber v3 16,478 / 15,494
req/s; epoll inline 14,266. Vayu ahead in both runs on this box;
dedicated-hardware external-load confirmation still recommended.

## v2.0.0: Ctx interface + zero-alloc hot paths

| Benchmark | Result |
|---|---|
| Static dispatch (SendString) | 52 ns/op, 0 B, 0 allocs |
| Param dispatch (SendString) | ~200 ns/op, 0 B, 0 allocs |
| Static JSON (Map) | ~490 ns/op, 2 allocs (the Map + boxing) |
| Reactor parse | ~860 ns/op, 4 allocs (target + header values) |

Full-server vs **Fiber v3.0.0** (same harness/VM, JSON GET /, 50
keep-alive workers): Vayu ~16.1k req/s, Fiber v3 ~15.7-16.2k req/s,
epoll inline ~15.1k — parity within noise under current shared-CPU
throttling (absolute numbers dropped vs v1.6 runs for both).
Dedicated-hardware external-load numbers still required for any
"fastest" claim.

## v1.6.0 performance phase

Micro-benchmarks (in-process, this VM):

| Benchmark | Before | After |
|---|---|---|
| Router static dispatch | 108 ns, 1 alloc | 70 ns, 1 alloc (SendString body copy) |
| Router param dispatch | 484 ns, 216B, 6 allocs | 285 ns, 56B, 3 allocs |
| Static JSON dispatch | 1003 ns, 480B, 9 allocs | ~390 ns, 400B, 3 allocs |
| Param JSON dispatch | 1335 ns, 608B, 14 allocs | ~660 ns, 464B, 6 allocs |
| Dispatch+write response | 1408 ns, 768B, 10 allocs | ~620 ns, 400B, 3 allocs |
| Reactor request parse | (new bench) | ~710 ns, 128B, 11 allocs |

Changes: nested-map static routing (no key concat), segment/param
stack buffers, single-key + manual-escape JSON encoder, Content-Type
fast field, pooled response buffer, header slice reuse in pooled Ctx,
bytes-based reactor parser, epoll inline fast path (reused buffers,
direct fd writes, no nonblock toggling per request).

Full-server (same shared-VM workload, alternating runs): Vayu
~31-33k req/s, Fiber ~30-35k, Gin ~25k, stdlib ~27k — parity with
Fiber within noise. **Epoll inline improved ~19k -> ~30k req/s**,
now at parity with the goroutine engine on this workload while
keeping idle-connection scalability.

Soak: 15s, 50 workers, mixed static/param JSON: 457,481 requests,
30,499 req/s, 0 errors, heap 1.8MB after GC (client+server same
process). Longer dedicated-hardware soak still recommended.

## Full-server comparison (v0.8.0, historical)

Same workload/environment as below. Three alternating runs each:

| Server | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Vayu v0.8 | 32,125 | 29,907 | 32,052 |
| Fiber v2.52 | 31,911 | 30,147 | 32,286 |
| Gin v1.10 | 27,707 | 24,925 | 25,750 |
| stdlib | 24,877 | 25,641 | 25,532 |

Honest reading: Vayu is now **at parity with Fiber within run-to-run
noise** on this box/workload, and **~20% ahead of Gin/stdlib**.
Improvements since v0.2: Ctx pooling, allocation-light response
writer, parser fast paths (origin-form target, ReadSlice lines,
method/header interning), coarse deadline syscalls. This is one
micro-workload on a shared VM with client+server co-located — not a
universal "fastest" claim. Dedicated-hardware external-load numbers
remain the real test.

## Full-server comparison (v0.2.0, historical)

Workload: `GET /` returning `{"hello":"world"}` JSON, 50 concurrent
keep-alive workers, 3 s per run, Go HTTP client load generator.
Environment: this dev VM (4 vCPU visible, ~1.5 CPU shared quota) with
**client and server on the same box** — absolute numbers and p99 are
distorted by CPU contention; relative ordering is the signal.
Reproduce with a separate bench module (keeps core zero-dependency):
vayu (Cells:-1) vs stdlib net/http vs Gin v1.10 vs Fiber v2.52.

Representative runs (req/s, higher is better):

| Server | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Vayu v0.2 | 28,796 | 30,388 | 28,555 |
| Fiber v2.52 | 31,568 | 31,644 | 31,597 |
| Gin v1.10 | 25,752 | 24,794 | — |
| stdlib | 25,891 | 27,275 | — |

Honest reading: Vayu is **ahead of Gin and stdlib (~10%)** and
**~7-10% behind Fiber** on this micro-workload in this environment.
Closing the Fiber gap is the job of the io_uring/epoll cell reactor
phase (docs/STATUS.md). No "fastest" claim is made until then, measured on
dedicated hardware with an external load generator.

## Router dispatch (in-process)

```
BenchmarkRouterStatic   ~106 ns/op    8 B/op   1 allocs/op
BenchmarkRouterParam    ~544 ns/op  216 B/op   6 allocs/op
```
`go test -run=NONE -bench=. -benchmem .`

## Epoll reactor (v0.3.0)

Same workload: epoll engine ~17.7k req/s (worker dispatch) /
~19.2k req/s (inline handlers) vs goroutine engine ~25.5-28k and
Fiber ~30.6k on this box. The reactor's win is idle-connection
scalability (no goroutine per connection), not hot keep-alive
throughput yet. Default engine remains goroutine; enable epoll for
many-idle-connection workloads. Parser allocation + per-request
syscall reduction is the next performance phase.
