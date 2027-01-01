# Benchmarks

## v7.3.6: c50 latency (cells/acceptors) + shape rotation

Diagnosis of the v7.3.5 Mac c50 text/json gap: dispatch micro
was unchanged (~400ns static JSON, text 0 allocs), so the gap
was scheduling, not handler work. Two suspects confirmed by VM
A/B (c50, 3 rounds, GOMAXPROCS 2/2, medians): bench pinned
`Acceptors: 4` per cell and `Cells: -1` resolved to NumCPU —
on Sujit's Mac that is 10 cells × 4 = 40 parked accept
goroutines under SERVER_GOMAXPROCS=5. VM medians text/json:
base (cells=NumCPU, acc4) 61,048/60,045; acc1 64,596/61,187;
cells1+acc1 64,774/60,181; fh 58,326/54,544; Fiber
61,131/60,544. Fixes: `Cells: -1` now resolves to GOMAXPROCS
(production default too — extra cells beyond process
parallelism only add parked acceptors), bench pins 1
acceptor/cell (backlog 4096 + ramp/redial cover bursts),
run.sh rotates shape order by round+server so no shape always
eats the cold-server ramp, bench vayu gained transport A/B
flags (`-cells/-acceptors/-backlog/-reactor`, defaults = pinned
config).

VM SHORT-equivalent (linux, c50/200/500, 3s, 3 runs,
GOMAXPROCS 2/2, 0 invalid legs) medians: c50 text Vayu 64,358
led (fh 54,474, Fiber 62,023), json 62,366 led, param 60,496
led, secured Fiber 56,237 vs Vayu 53,827 (spreads overlap);
c200 Vayu led json/param, text Fiber tie, secured Fiber;
c500 Vayu led json/param/secured, text Fiber. VM is
steal-bound with wide spreads — directional only, no win
claimed inside noise; Mac SHORT rerun decides c50.

## v7.3.5 Mac SHORT run (Sujit, 2027-01-01) — churn fix confirmed

darwin/arm64, go1.27.5, SERVER/LOAD GOMAXPROCS 5/5, 5s legs,
3 runs, shapes text/json/param/secured, fh v0.0.39, Fiber v3.8.0.
**Zero errors, 0 invalid legs at c50/c200/c500** — the v7.3.5
redial/ramp/backlog fixes held on his Mac (v7.3.4 run had
hundreds of dial errors and collapsed achieved concurrency).
Medians of valid legs, req/s:

| Conc | Shape | Vayu | fh | Fiber | Winner |
|---|---|---|---|---|---|
| 50 | text | 79,540 | **84,349** | 81,685 | fh |
| 50 | json | 78,446 | 81,802 | **84,384** | Fiber |
| 50 | param | 83,283 | 83,530 | 81,177 | tie |
| 50 | secured | 80,783 | 81,961 | 81,053 | tie |
| 200 | text | **85,229** | 80,120 | 78,979 | Vayu |
| 200 | json | **85,871** | 82,394 | 82,936 | Vayu |
| 200 | param | **86,137** | 84,216 | 83,728 | Vayu |
| 200 | secured | **84,898** | 84,065 | 81,131 | Vayu (tie fh) |
| 500 | text | **83,065** | 80,528 | 82,244 | Vayu (tie) |
| 500 | json | **84,713** | 81,044 | 83,878 | Vayu (tie) |
| 500 | param | **84,602** | 78,256 | 81,767 | Vayu |
| 500 | secured | 79,434 | **81,614** | 80,259 | fh (tie) |

Caveats: 5s legs / 3 runs and machine variance are large (fh text
c50 spread 75,521–87,301; Vayu json c50 rounds 78.4/78.4/85.7k),
all servers compress near the ~85k loopback ceiling, and c50 is
latency-bound (p50 ~590µs). Vayu c50 text rounds were
consistently 78.7–81.0k vs 85,138 in the v7.3.2 10s/5-run sweep
while fh/Fiber stayed similar — that c50 text/json gap is the
v7.3.6 lever. Secured is Kavach cap vs fh/Fiber static bearer
(not same work; see bench/README.md fairness audit).

## v7.3.5: connection-churn fix (load gen + listen backlog)

Sujit's v7.3.4 Mac sweep (2027-01-01, darwin/arm64, 5/5
GOMAXPROCS, 10s, 5 rounds; paste truncated at c500 round 4)
medians, req/s:

Concurrency 10: text Vayu 70,320 / fh 66,778 / Fiber 66,728;
json 70,304 / 68,528 / 66,894; param 70,593 / **72,183** / 65,994;
echo 69,388 / **71,247** / 66,384; secured **72,488** / 66,663 /
68,697 (Vayu secured leads c10 after the v7.3.3 optimization).
Concurrency 50: text 82,160 / **83,595** / 82,444; json 83,240 /
83,163 / **83,559**; param **84,315** / 80,823 / 83,240; echo
**83,416** / 82,735 / 82,791; secured 83,574 / 83,518 / **84,363**
(Fiber +0.9%). Contamination caveat: several legs collapse across
ALL servers (load_cpu_cores 1.2-1.6 vs ~2.5, p95 4-11ms, p99
10-50ms) — machine contention/throttling, medians contaminated.
c200: Vayu io_errors 7-47 on several legs (text INVALID 3/5
rounds), fh/Fiber mostly clean; valid medians Fiber ~84-85k
leading, Vayu ~83-85k. c500: dial_errors in the hundreds for all
three, achieved concurrency collapsed — most legs INVALID,
unrankable. Full sweep ~50min: too long.

Root causes found in code (v7.3.5 fixes):
1. Load workers exited on first dial/io error — concurrency never
   recovered (347 dial errors = achieved 153 all leg). Now workers
   redial with jittered backoff, ramp staggered, warmup on the
   same connections (no TIME_WAIT churn), achieved concurrency is
   time-weighted, validity = error_rate >0.1% or achieved <90%.
2. Vayu used net.Listen everywhere = OS backlog (darwin
   kern.ipc.somaxconn default 128) vs 500 simultaneous dials; fh
   kernel defaults backlog 4096, Fiber/tcplisten uses somaxconn.
   Now Config.ListenBacklog (default 1024, raw listen(2) on
   linux/darwin, negative = OS default) + Config.Acceptors
   (bench: 4096/4). Operators on darwin may still need
   `sudo sysctl -w kern.ipc.somaxconn=4096` — the kernel caps the
   queue regardless of the requested backlog.
3. run.sh prints a compact SUMMARY (valid-leg medians, winner,
   spread, invalid counts) — paste only that. SHORT=1 runs the
   deciding sweep in ~9-10min (c50/200/500, 5s, 3 runs,
   text/json/param/secured).

VM verify (linux, c200+c500, text+secured, 3s, 2 rounds): zero
errors on every leg for all three servers, achieved_mean
>=498.9/500, summary auto-printed. Medians: c200 text Vayu 63,648
led, secured Fiber 55,302 vs Vayu 54,318 (within 2%, tie); c500
text Fiber 64,447 / fh 60,014 / Vayu 57,704, secured Fiber 56,198
/ Vayu 54,694 / fh 52,280. VM steal-bound (p95 ~64ms all servers)
— churn fix proven, ranking is not; Mac SHORT rerun decides.
Fault-injection proof: server killing every conn after 100
requests held achieved_mean 49.3/50 with redial (old generator
collapsed to 0), error_rate 0.99% correctly INVALID.

## v7.3.4: high-concurrency transport + bench fairness

Bench fairness fix: fh v0.0.39 `fh.New()` defaults to production
mode, which silently sets `MaxConnectionsPerIP=100`; all bench load
is from 127.0.0.1, so fh dropped 100 conns at c200 / 400 at c500
(~100 achieved concurrency, p50 halved). Bench now sets equal
10,000 conn ceilings on all three servers and marks any leg with
errors or achieved concurrency <90% of target `validity=INVALID`
— never rank an INVALID leg. See bench/README.md fairness audit.

Transport changes (goroutine engine, the darwin path): sharded
in-flight counter (32 cache-line shards, exact sum; was one
contended atomic Add pair per dispatch), lock-free isClosing
(was a mutex twice per request), streaming/promotion route gates
(no second router match per request while no such route exists),
flush without per-request closure, conn-local ctx + response
buffer (no sync.Pool churn, direct conn write), header-parse
allocs removed (Expect/Connection/Transfer-Encoding). Serve-cycle
allocs/op: text 2->0, json 4->2 (handler Map), param 6->3
(handler), echo 3->1 (body). Syscalls (strace, 42k keep-alive
reqs): ~1.0 write + ~1.005 read per request, no per-request
deadlines. Hardened/slow-loris limits unchanged.

VM three-way c50+c200 (2s/shape, 5 rotating rounds, medians,
errors=0, all legs VALID) was steal-bound: p99 ~60-90ms on every
server, round spreads up to 2x, absolute ~11-21k vs ~55k in
quieter sessions. Medians (req/s) are recorded for completeness
but are NOT a ranking — spreads overlap on every shape:

| Shape | c50 Vayu | c50 fh | c50 Fiber | c200 Vayu | c200 fh | c200 Fiber |
|---|---|---|---|---|---|---|
| text | 10,989 | 14,550 | 15,764 | 14,991 | 14,049 | 21,392 |
| json | 11,958 | 14,410 | 17,480 | 14,311 | 12,494 | 17,258 |
| param | 10,541 | 13,900 | 15,240 | 12,441 | 14,274 | 17,064 |
| echo | 12,503 | 11,072 | 12,914 | 11,242 | 16,505 | 15,049 |
| secured | 13,076 | 7,108 | 16,131 | 14,450 | 15,966 | 17,004 |

No win or loss claimed from this VM session. The deciding test is
Sujit's Mac rerun with the fixed bench:
`DURATION=10s RUNS=5 CONCURRENCY=10,50,200,500 SERVER_GOMAXPROCS=5 LOAD_GOMAXPROCS=5 ./run.sh`

## v7.3.3: secured-path optimization (cap verify single-pass)

Changes: precomputed HMAC ipad/opad SHA-256 midstates per issuer
key (root verify/mint clones a midstate instead of re-compressing
both pad blocks); single-pass verify (bounded structural scan ->
signature chain -> caveat parse+fold, no caveat/block slices,
caveats parsed only after the chain verifies); wire-trusting
validation (parser-enforced checks not re-scanned, SWAR byte
validation); typed cap slot on ctx (no ext-map alloc/boxing in
Require); consume against Require's single clock read. No
verification cache: revocation/epoch/denylist/expiry/canary are
checked on every request exactly as before, MAC compare stays
constant-time, attenuation monotonicity unchanged.

Micro (shared VM, go1.27.5, medians; ceilings set before the pass
in parentheses):

| Benchmark | v7.3.2 | v7.3.3 | Ceiling |
|---|---|---|---|
| CapVerifyHMAC | ~3,299 ns, 4 allocs | ~2,300 ns, 1 alloc | <=2,500 ns, <=2 |
| CapRequireHMAC | ~4,398 ns, 7 allocs | ~3,300 ns, 4 allocs | <=3,500 ns, <=4 |
| DispatchSecured/secured | ~2,716 ns, 7 allocs | ~2,400 ns, 3 allocs | — |
| DispatchSecured/json | ~414 ns, 2 allocs | ~430 ns, 2 allocs | — |

In-process secured dispatch is ~5-6x the trivial json dispatch in
ns/op because cap verification (~2.3us) dominates a ~0.4us handler;
the meaningful overhead ratio is full-server req/s vs own /json
below. Ed25519 verify allocs 4->1 (crypto-bound ns unchanged).

VM three-way (50 conns, 3s/shape, 5 rotating rounds, medians,
errors=0, heavily contended shared VM — spreads overlap on every
shape, ratios only): text Fiber 58,226 / Vayu 56,653 / fh 53,308;
json Vayu 54,489 led; param Vayu 53,343 led; echo Vayu 47,575 led;
secured Fiber 49,677 / Vayu 48,063 / fh 47,887 (Vayu ahead of fh,
-3.3% vs Fiber bearer, inside spread). Final-build secured rerun
(json+secured, 5 rounds): json Vayu 47,325 led; secured Vayu
43,143 / Fiber 40,016 / fh 38,142 — Vayu led the secured leg in
that session, spreads wide and overlapping, so no win is claimed
inside noise. Secured overhead vs own /json across the two
sessions: Vayu -12%/-9%, fh -6%/-13%, Fiber -6%/-9% (bearer).
Sujit's Mac rerun (below) decides; his 200/500 legs are now
received and recorded below (fh legs there are INVALID — see the
per-IP cap fairness defect — and a fixed-config rerun is pending).

## Sujit's Mac sweep (2026-12-31): v7.3.2, concurrency 10/50/200/500

Run by Sujit on his Mac: darwin/arm64, go1.27.5, 10 CPU,
`SERVER_GOMAXPROCS=5 LOAD_GOMAXPROCS=5`, 10s/shape, 5 rotating
rounds. Medians, req/s, higher is better. Errors=0 at concurrency
10/50; the 200/500 legs carry the fh connection-drop defect and
error churn detailed below. Load generator used ~2.0-2.6 of its 5
cores; from 50 conns up all three servers compressed to ~85k req/s
(loopback/load ceiling still compressing gaps — the 200/500
medians sit on the same ~82-86k plateau, so gaps there are ceiling
noise as much as server cost).

Concurrency 10:

| Shape | Vayu v7.3.2 | fh v0.0.39 | Fiber v3.8.0 | Winner |
|---|---|---|---|---|
| GET /text | **73,286** | 71,492 | 71,606 | Vayu |
| GET /json | **74,746** | 71,458 | 70,478 | Vayu |
| GET /users/:id | **75,203** | 71,251 | 68,952 | Vayu |
| POST /echo | **73,785** | 66,405 | 70,550 | Vayu |
| GET /secured | 70,628 | 70,442 | **71,229** | Fiber (+0.85% over Vayu) |

Concurrency 50:

| Shape | Vayu v7.3.2 | fh v0.0.39 | Fiber v3.8.0 | Winner |
|---|---|---|---|---|
| GET /text | **85,138** | 84,840 | 82,851 | Vayu |
| GET /json | **85,099** | 84,887 | 82,648 | Vayu |
| GET /users/:id | **85,462** | 84,735 | 85,151 | Vayu |
| POST /echo | **85,327** | 85,002 | 85,106 | Vayu |
| GET /secured | 84,290 | 84,887 | **85,241** | Fiber (+1.13% over Vayu; fh +0.71%) |

Plain shapes: Vayu led every shape at both concurrencies (param
included — the v7.3.1 Mac tie is closed). Secured is the remaining
gap, with the asymmetry below: Vayu verifies an attenuated,
bound, expiring, revocable cap per request; fh/Fiber check a
static bearer key. Secured overhead vs own /json at 50 conns:
Vayu -0.95%, fh ~0%, Fiber +3.1% (ceiling noise). v7.3.3 targets
exactly this leg (cap verify 3,906->~2,300 ns/op, 4->1 allocs on
the VM; see below) without weakening revocation/expiry checks.

Concurrency 200 (medians; **fh legs INVALID** — see below):

| Shape | Vayu v7.3.2 | fh v0.0.39 | Fiber v3.8.0 | Winner |
|---|---|---|---|---|
| GET /text | 83,982 | 84,644 | **85,540** | Fiber (+1.9% over Vayu) |
| GET /json | 82,692 | 84,819 | **85,778** | Fiber (+3.7% over Vayu) |
| GET /users/:id | 83,690 | 85,149 | **85,679** | Fiber (+2.4% over Vayu) |
| POST /echo | 83,158 | 85,569 | **85,985** | Fiber (+3.4% over Vayu) |
| GET /secured | 82,351 | 85,272 | **85,664** | Fiber (+4.0% over Vayu; bearer) |

fh dropped exactly 100 connections on every shape at c200
(`io_errors=100`), running at ~100 achieved concurrency — half the
target — with p50 1.17ms vs Vayu/Fiber 2.35ms (half the queueing).
Root cause, found in fh v0.0.39 source: `fh.New()` defaults to
`ModeProduction`, which silently caps `MaxConnectionsPerIP` at 100
when unset; all bench load comes from 127.0.0.1. That is a
bench-config fairness defect, so fh's c200 (and c500) numbers are
**not a ranking** — neither a win nor a loss for fh. The bench now
sets `fh.WithMaxConnectionsPerIP(10_000)` (and an equal explicit
10,000 ceiling on Vayu/Fiber; see bench/README.md "Fairness
audit"), and the load generator marks any leg with errors>0 or
achieved concurrency <90% of target `validity=INVALID`. A rerun is
required for valid fh c200/c500 legs. The Vayu-vs-Fiber reading at
c200 stands: Fiber led every shape by ~2-4%, on the same ~85k
ceiling plateau as c50.

Concurrency 500 (medians of the leading server only; **error churn
on all three — not a clean ranking**):

| Shape | Leader | Median req/s |
|---|---|---|
| GET /text | Vayu | 83,552 |
| GET /json | fh | 84,706 |
| GET /users/:id | fh / Fiber tie | ~82,210 |
| POST /echo | Fiber | 81,375 |
| GET /secured | Fiber | 84,524 |

Errors at c500: fh 400/shape (the same 100-per-IP cap — ~100
achieved), Vayu 0-340 and Fiber 0-188 varying by shape/round,
achieved concurrency 291-500 varying. With connection churn at
that scale the medians above are recorded for completeness only;
no winner is claimed at c500 for any server. Valid c500 numbers
need the fixed bench config (above), adequate fd limits, and
error-free legs.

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
VM, spread wide — the Mac sweep rerun (recorded above; fh@200
there reproduced the same 100-connection drop, now root-caused to
fh's default 100-per-IP cap and fixed in bench config) decides:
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
connection counts to move off the ceiling) was pending at this
version; it has since been run for v7.3.2 (see the Mac sweep
above). This remains one workload on one machine with co-located
load — no universal "fastest" claim, and the shared-VM tables
below remain the comparison for that environment.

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
