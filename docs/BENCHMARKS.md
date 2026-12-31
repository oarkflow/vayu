# Benchmarks

## v7.3.2: ctx memo + cap-verify optimization, sweep + secured shape

Changes: ctx-local last-route memo (generation-checked, configurable
via `Config.RouteMemo`), targeted `putCtx` reset (ctx is 1104 bytes;
whole-struct reset profiled 24-34% flat), small-array route-cache
buckets/static table, header-parse fast paths; cap verify straight-line
optimization (HMAC verify 6,042→3,906 ns/op, 33→4 allocs; Require
8,252→5,160 ns/op same-session A/B). Bench gained a concurrency sweep
(`CONCURRENCY=10,50,200,500`), `SERVER_GOMAXPROCS`/`LOAD_GOMAXPROCS`
partitioning, load-generator CPU reporting, and a `secured` shape.

VM run 2026-12-31 (shared VM heavily contended by other tenants —
absolute req/s ~22k vs ~55k in the v7.3.1 session, p99 ~60ms; ratios
only, medians of 5 rotating rounds, 50 conns, 3s/shape, errors=0):

| Shape | Vayu v7.3.2 | fh v0.0.39 | Fiber v3.8.0 | Winner |
|---|---|---|---|---|
| GET /text | 22,415 | 21,527 | **22,910** | Fiber (+2.2% over Vayu) |
| GET /json | **21,935** | 21,041 | 20,976 | Vayu (+4.2% fh, +4.6% Fiber) |
| GET /users/:id | **22,260** | 20,829 | 20,998 | Vayu (+6.9% fh, +6.0% Fiber) |
| POST /echo | **19,376** | 18,621 | 18,501 | Vayu (+4.1% fh, +4.7% Fiber) |
| GET /secured | 18,877 | 19,884 | **20,650** | Fiber (bearer; see asymmetry) |

Secured asymmetry — not same work: Vayu verifies an attenuated,
audience/resource/tenant-bound, expiring, epoch-revocable Kavach cap
(reusable within expiry in this bench, not single-use; ~221-byte
header) on every request; fh/Fiber check a static bearer key
(constant-time compare, ambient, no expiry/scope/revocation, 58-byte
header). Overhead vs own plain /json: Vayu -14%, fh -5%, Fiber -2%.
That is the measured cost of the stronger guarantee on this VM, not
an apples-to-apples loss. Single-use caps (`max_uses=1`, replay
denied) have no bearer equivalent at any speed.

Concurrency sweep (VM, 3 rounds, 2s/shape, plain shapes; fh@200
dropped 100 conns on every shape with its defaults — io_errors=100,
Vayu/Fiber clean): at 10 conns Vayu led text/json/echo, fh param
(+4.0%); at 200 conns Vayu led json/echo, Fiber param (+4.5% over
Vayu), fh text (+11% over Vayu, with the dropped conns). Contended
VM, spread wide — the Mac sweep rerun decides:
`DURATION=10s RUNS=5 CONCURRENCY=10,50,200,500 SERVER_GOMAXPROCS=5 LOAD_GOMAXPROCS=5 ./run.sh`
(raise `ulimit -n` first if `fd_limit=` prints <1000). No universal
"fastest" claim.

## Sujit's Mac run (2026-12-31): three-way vs fh + Fiber, v7.3.1

Run by Sujit on his Mac, not on the shared VM: darwin/arm64, go1.27.5,
10 CPU, 50 conns, 3s/shape, 5 rotating rounds, errors=0. The Kavach
example also passed on the same machine end to end
(401 → mint → 200 → replay 403 → ledger). Medians, req/s, higher is
better:

| Shape | Vayu v7.3.1 | fh | Fiber | Winner |
|---|---|---|---|---|
| GET /text | **77,344** | 76,988 | 76,624 | Vayu (+0.5% fh, +0.9% Fiber) |
| GET /json | **78,620** | 76,772 | 77,077 | Vayu (+2.4% fh, +2.0% Fiber) |
| GET /users/:id | 77,981 | **78,039** | 77,611 | fh (+0.07% over Vayu — a tie) |
| POST /echo | **78,598** | 76,809 | 76,634 | Vayu (+2.3% fh, +2.6% Fiber) |

Honest reading: Vayu led three of four shapes on Sujit's Mac; param
was the only shape it did not lead, and there fh's edge was 0.07%
(58 req/s), well inside run-to-run noise — call it a tie, not a loss
or a win for either side. All three servers compressed into
75–79k req/s with p50 ~630us at 50 conns, which points to a
co-located load-generator / loopback ceiling rather than a server
limit: the load generator and servers shared the same 10 CPUs, so
the numbers likely understate every server and squeeze the gaps
between them. Vayu ran its goroutine transport on darwin (no
epoll/io_uring path there). A concurrency sweep rerun (varying
connection counts to move off the ceiling) is pending; until then
this is one workload on one machine with co-located load — no
universal "fastest" claim, and the shared-VM tables below remain
the comparison for that environment.

## v7.3.1 param/text optimizations: three-way vs fh v0.0.39 + Fiber v3.8.0

Method: same harness as v7.3.0 fh comparison — identical handlers in
`bench/cmd/{vayu,fh,gofiber}` (Vayu handlers unchanged, `c.JSON(vayu.Map)`),
raw keep-alive load, 50 conns, 3s/shape, 0.7s warmup, 5 rounds rotating
server order, medians, go1.27.5, shared VM 4 CPU, 2026-12-31, errors=0
in all 60 runs. Per-shape spread 4-19%; ratios are the signal, absolute
numbers drift between sessions. Sujit's Mac with external load decides.

| Shape | Vayu v7.3.1 | fh v0.0.39 | Fiber v3.8.0 | Winner |
|---|---|---|---|---|
| GET /text | 55,245 | 52,853 | **58,513** | Fiber (+5.9% over Vayu) |
| GET /json | **54,392** | 50,655 | 51,140 | Vayu (+7.4% fh, +6.4% Fiber) |
| GET /users/:id | **51,920** | 49,714 | 51,416 | Vayu (+4.4% fh, +1.0% Fiber) |
| POST /echo | **46,997** | 41,767 | 42,047 | Vayu (+12.5% fh, +11.8% Fiber) |

Vs the v7.3.0 session medians (text 56,327 / json 53,334 / param 50,487 /
echo 45,473): Vayu json +2.0%, param +2.8%, echo +3.4%, text -1.9%
(within session noise; Fiber text lead also within its 15% spread).
Changes: param-route template cache (`Config.RouteCache`, default on,
capacity 1024; static-sibling snapshots preserve static precedence and
405-shadow semantics; wildcard/optional/host shapes fall back to trie),
small-array trie children (fanout <=8), `c.JSON` fast path for
`map[string]string`/small `Map` (encoder 0 allocs; remaining dispatch
allocs are the handler's map literal itself), putCtx empty-map skip.
Micro (shared VM): RouterMatch param cache hit ~117-143ns/0 allocs vs
~136-140 disabled (disabled already includes small-array children);
DispatchJSON param ~567-596ns/3 allocs (was 654ns); ZeroAlloc paths
remain 0 allocs/op. No universal fastest claim.

## v7.3.0 Kavach: no lean-path degradation, vs Fiber v3.8.0

Method: identical handlers/payloads in `bench/cmd/{vayu,gofiber}`,
raw keep-alive load generator (`bench/cmd/load`, 50 conns, 3s/shape,
0.7s warmup, alternating order), go1.27.5, shared VM 4 CPU
(AMD EPYC 9D25), 2026-12-31. Baseline = merged v7.2.2+upload tree
before Kavach code (3 rounds); after = v7.3.0 (8 rounds total).
Medians, req/s, higher is better. Run-to-run spread on this VM is
±5-10% and absolute numbers drift between sessions for both servers;
the Vayu/Fiber ratio per shape is the signal. Sujit's Mac with an
external load generator is the deciding test — rerun `bench/run.sh`.

| Shape | Vayu before | Vayu v7.3.0 | Fiber v3.8.0 (after session) | Winner |
|---|---|---|---|---|
| GET /text | 57,118 | 54,845 | 52,687 | Vayu |
| GET /json | 53,888 | 51,901 | 50,736 | Vayu |
| GET /users/:id | 53,148 | 51,836 | 49,532 | Vayu |
| POST /echo (bind+encode) | 42,685 | 46,512 | 40,583 | Vayu |

Honest reading: in the baseline session Fiber led /text by ~3%
(59,116 vs 57,118) and Vayu led the other three shapes. In the
after sessions Vayu led all four shapes in the 5-round run and 3/4
in the 3-round run (text within 0.6%). Absolute Vayu numbers are
lower than baseline on text/json/param while Fiber's dropped more
in the same sessions — session drift, not a measured Kavach cost:
the lean path is unchanged and allocation benchmarks are identical
before/after (ZeroAlloc paths 0 allocs/op; DispatchJSON static
2 allocs/336B, param 3 allocs/352B; ns/op within noise). No
universal "fastest" claim: one workload, co-located load generator,
shared VM.

### Kavach overheads (opt-in only, same VM, go1.27.5)

| Operation | ns/op | allocs |
|---|---|---|
| Cap verify (HMAC macaroon) | 4,853 | 33 |
| Cap verify (Ed25519 chain) | 167,601 | 23 |
| Cap attenuate (HMAC / Ed25519) | 4,524 / 98,532 | 31 / 42 |
| Cap mint (HMAC) | 4,648 | 25 |
| Cap check (in-process) | 184 | 0 |
| RFC 9421 verify (Ed25519 / ES256) | 104,018 / 124,896 | 38 / 58 |
| DPoP verify (Ed25519) | 101,107 | 41 |
| Seal field 256B / 4KiB | 2,971 / 6,362 | 12 |
| Open field 256B / 4KiB | 2,301 / 5,207 | 9 |
| Blind index | 1,155 | 12 |
| WASM compartment call / KV | 5,402 / 6,858 | 11 / 25 |
| Process compartment IPC / host-cap | 42,001 / 93,156 | 14 / 21 |

Ed25519 numbers are inflated by shared-VM throttling (verify is
~50us on unthrottled hardware); rerun `go test -bench
'BenchmarkCap|BenchmarkProof|BenchmarkSeal|BenchmarkWasm|BenchmarkProcess'
-benchmem .` on target hardware. Secure-profile routes pay these
costs; plain routes pay none of them. Never headline plain-path
numbers for the secure profile.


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
