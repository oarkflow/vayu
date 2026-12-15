# Vayu

A zero-dependency, multi-protocol HTTP server framework for Go:
Fiber-like API, fast compiled router, n8n-style workflow/DAG pipelines,
server-rendered pages, WebSocket, SSE, raw TCP/UDP — **standard library
only** (`go.mod` has no `require` lines).

> Status: v2.9.0. See [STATUS.md](STATUS.md) for exactly what
> is implemented and tested vs. what is on the roadmap (HTTP/3/QUIC,
> io_uring cell reactor, visual workflow editor). The full target
> architecture is in [ARCHITECTURE.md](ARCHITECTURE.md).

## Quick start

```go
package main

import (
	"log"

	"github.com/sujit/vayu"
)

func main() {
	app := vayu.New()
	app.Use(vayu.Logger(), vayu.Recover())

	app.Get("/", func(c vayu.Ctx) error {
		return c.SendString("Hello, Vayu!")
	})
	app.Get("/users/:id<int>", func(c vayu.Ctx) error {
		return c.JSON(vayu.Map{"id": c.ParamsInt("id")})
	})
	app.Query("/search", func(c vayu.Ctx) error { // QUERY: safe, with body
		return c.JSON(vayu.Map{"query": c.JSONData()})
	})

	log.Fatal(app.Listen(":8080"))
}
```

```bash
go run ./examples/api        # REST API + QUERY/EXCHANGE + OpenAPI + admin
go run ./examples/pages      # server-rendered pages
go run ./examples/chat       # WebSocket chat + SSE feed
go run ./examples/workflow   # workflow DAG: branch/parallel/retry/JSON
go run ./examples/all-methods
go run ./examples/tcp-udp
go run ./examples/automation # cron/event/queue/journal/credentials/editor
```

## Features

**Router** — static-route fast path + segment trie, typed params
(`:id<int>`, `:id<uuid>`, `:slug<slug>`, `:x<regex:...>`), wildcards,
groups, host routing (`app.Host("*.example.com")`), named routes +
`URLFor`, correct 404/405 with `Allow`, auto HEAD/OPTIONS.

**All HTTP methods** — GET…DELETE, QUERY (RFC 10008), CONNECT (tunnel +
`c.Tunnel(addr)`), EXCHANGE, WebDAV family, and any custom method via
`app.RegisterMethod("FROBNICATE", vayu.Method{Idempotent: true, ...})`.
Methods carry semantics (safe/idempotent/cacheable/body) that drive
retries, caching and `Allow` headers.

**Protocols** — HTTP/1.1 (own parser: keep-alive, chunked, anti-smuggling
checks, limits/timeouts), HTTP/2 over TLS via stdlib ALPN dispatch into
the same handlers, WebSocket (RFC 6455, fragmentation, ping/pong),
SSE (events, comments/heartbeat, Last-Event-ID), raw TCP and UDP
services in the same app. HTTP/3/QUIC is roadmap (config flag errors
loudly instead of silently pretending).

**Workflow / DAG pipelines** — three levels:
```go
app.Get("/x", handler)                                   // 1. route
app.Route("POST", "/orders").Use(auth).Then(create)      // 2. pipeline
app.Flow("checkout").                                    // 3. workflow DAG
	Then(auth).
	If("{{ $json.total > 0 }}", charge, reject).         // branching
	Parallel(vayu.AllMustSucceed, reserve, chargeCard).   // fan-out/join
	Then(notify).
	Respond(201, orderJSON).
	On("POST", "/checkout")
```
Plus JSON workflow definitions (triggers/nodes/edges/ports/conditions,
n8n-style) via `app.LoadWorkflowJSON`, custom nodes via
`app.RegisterNode`, retries/timeouts, condition expression language
(`$json`, `$vars`, `$headers`, `$node["Name"]`, `len()`, comparisons,
`&&`/`||`), and per-execution traces at `GET /admin/executions`.

**Pages** — `app.Templates("views/*.html")`, `c.Render("home", data)`
(auto-escaping), `app.Page(...)`, `app.Static("/static", "public")`
with ETag/cache headers and traversal protection, form handling,
redirects, cookies/sessions via middleware.

**API tooling** — OpenAPI generation (`app.MountOpenAPI`), management
API (`app.MountAdmin`: workflows, executions, routes, methods, health),
outbound `vayu.HTTPCall` for api.httpCall nodes.

**Middleware** — Logger, Recover, CORS, RequestID, SecureHeaders,
Compress (gzip), RateLimit, AuthBearer/AuthAPIKey/AuthFunc, Timeout,
CacheControl.

**Production basics** — graceful shutdown, read/write/idle timeouts,
header/body limits, panic recovery, TLS (SNI/mTLS via
`StartTLSConfig`), structured errors, health endpoint.

## What's new in v2.9 (Phase 6: perf/workflow + CLI)

- ConcurrencyLimit worker-pool middleware, PerIPRateLimit,
  precompressed static (.br/.gz), workflow Version + RequiredInputs
  schema validation, CLI `vayu new <name>` scaffold + `vayu routes`.

## What's new in v2.8 (Phase 5: ops/integrations)

- Health-check registry + MountHealth (liveness/readiness),
  MountStats (runtime stats + pprof), background job queue with
  retries/dead-letters, Cache/Storage/PubSub/Mailer abstractions
  with in-memory/local defaults (swap via plugins: Redis/S3/NATS).

## What's new in v2.7 (Phase 4: DX)

- DI container (`app.Provide/Resolve`), .env loader, env profiles,
  `BindEnv` struct binding, structured JSON logger, error taxonomy +
  RFC 9457 `c.Problem`, sub-app `app.Mount`, in-process `app.Test`
  client, `JSONSchemaFor` (OpenAPI schemas from structs).

## What's new in v2.6 (Phase 3: middleware/security)

- BasicAuth, JWT HS256 sign/verify + JWTAuth, response cache,
  Helmet headers, IP allow/deny, maintenance mode, API versioning,
  i18n middleware, audit log, password hashing helper.

## What's new in v2.5 (Phase 2: request core)

- Multipart uploads `c.FormFile/FormFiles` (+ Save), body parser
  registry `RegisterBodyParser` + `c.Bind` (JSON/form/text built-in).
- Validation struct tags + `BindQuery/BindHeaders` binding.
- Signed cookies, cookie options, sessions (pluggable store), CSRF.
- Content negotiation, dynamic ETag/304, range + streaming, reverse
  proxy handler, trusted-proxy `c.IP()`, idempotency middleware.

## What's new in v2.4 (Phase 1: lifecycle)

- Full lifecycle hooks: OnStartup/OnListen/OnReady, shutdown
  start/complete, OnConnection/Close, request phases
  (OnHeaders/OnBody/PreHandler/PostHandler/OnResponseStart/
  OnRequestEnd), OnErrorRecover (hook can handle response), OnPanic,
  OnNotFound/OnMethodNotAllowed callbacks, WS/SSE callbacks,
  workflow/node/trigger hooks, plugin/config/template/cert hooks.
- `app.Phase("preHandler"|"postHandler", priority, fn)` ordered phases.
- `app.OnCleanup(name, fn)` shutdown cleanup registry (LIFO, timeout).
- Zero cost when no hooks registered.

## What's new in v2.3

- **JSON beats stdlib everywhere measured**: Marshal struct 998 vs
  1508 ns, map 367 vs 1105 ns, Unmarshal struct 2024 vs 3921 ns,
  Unmarshal any 1019 vs 2158 ns; allocs equal or fewer in all.
- **Page layouts**: `app.Views("views", "layout")` or
  `app.Layout("layout")`; pages render into `{{.Embed}}` with data
  merged; `c.RenderWithoutLayout(...)` bypasses. Template names
  resolve with or without `.html`.
- **Startup banner**: Listen prints banner with address, routes,
  plugins, protocols, Go version, CPUs. Custom via `Config.Banner`,
  silence via `Config.DisableStartupMessage`.
- **Graceful signals built in**: Listen traps SIGINT/SIGTERM and
  drains (`Config.DisableSignals` to opt out).
- **Plugin system**: `Plugin` interface (`Name` + `Install(app)`),
  `app.UsePlugin(p)`, `app.Plugins()`, `PluginFunc` adapter.
  Plugins can register routes/middleware/workflow nodes/triggers/
  hooks — the integration point for future enhancements.
  See `examples/plugin`.
- **Lifecycle hooks**: `app.AddHook(vayu.Hooks{OnStartup, OnShutdown,
  OnRequest, OnResponse, OnError, OnRoute})` — zero cost when unset.

## What's new in v2.2

- **`github.com/sujit/vayu/json`** — lightweight drop-in replacement
  for `encoding/json` (Marshal/Unmarshal/MarshalIndent/Valid/Compact/
  Indent/HTMLEscape/Encoder/Decoder/RawMessage/Number/Marshaler/
  Unmarshaler + stdlib error types), ~1,700 lines, zero dependencies.
  Vayu core now uses it instead of stdlib json.
  Measured vs encoding/json (this VM): Marshal struct 1066 vs
  1621 ns/op (3 vs 7 allocs), Marshal map 401 vs 954 ns/op (2 vs 8),
  MarshalAppend struct 973 ns/op, Unmarshal struct 2601 vs 3968
  ns/op, Unmarshal any ~1994 vs 1990 ns/op (parity).
  Drop-in: change the import path, keep `json.` call sites.
  Extra: `json.MarshalAppend(buf, v)` for zero-alloc encoding into
  a reused buffer.
- Resource-light: zero dependencies, source tree ~708KB, stripped
  example binary ~7.0MB (all protocols+workflow+editor linked),
  CLI ~3.9MB, scratch Docker image, pooled buffers/contexts,
  0 alloc hot paths (v2.1), heap 1.8MB after 457k-request soak.
  Build with `-trimpath -ldflags="-s -w"` (deploy/Dockerfile does).

## What's new in v2.1

- **Zero allocations, 0 B/op on hot paths** (steady state, measured):
  static text dispatch 135ns, static JSONBuilder 194ns, param
  JSONBuilder 308ns, reactor parse 482ns, full parse+dispatch+write
  cycle ~1035ns — all 0 B/op, 0 allocs/op. Router alone: static
  43ns, param 198ns, 0 allocs.
- `c.JSONBuilder().Str("k","v").Int("n",1).Send()` and
  `c.JSONString(preEncoded)` — JSON without Map/boxing allocations.
  (`c.JSON(Map{...})` still allocates the Map you build, same as Fiber.)
- Reactor parser is unsafe zero-copy (fasthttp-style): path/header
  values view the read buffer; copy strings you retain past the handler.
- Common request headers stored in ctx fields, not the header map.
- Full-server vs Fiber v3.0.0 same harness/VM: Vayu 17.0k/16.2k
  req/s vs Fiber v3 16.5k/15.5k in alternating runs.

## What's new in v2.0 (breaking API)

- **`vayu.Ctx` is now an interface** (like Fiber v3): handlers are
  `func(c vayu.Ctx) error`; the concrete context is pooled internally.
  Request fields are accessors: `c.Method()`, `c.Path()`, `c.Host()`,
  `c.Protocol()`, `c.RemoteIP()`, `c.Authority()`.
- **Zero-allocation hot paths**: static dispatch 52ns/op 0 allocs,
  param dispatch ~200ns/op 0 allocs (SendString). Zero-copy
  SendString/HTML, pooled JSON encode buffer, `c.JSONMap` typed
  helper (no interface boxing), bytes-interned method/header parsing.
  JSON Map responses still allocate the user-built Map itself.
- Benchmarks now compare against **Fiber v3** (not v2): same harness,
  same VM, Vayu and Fiber v3 at parity (~16k req/s each under current
  shared-CPU throttling; earlier unthrottled runs ~31k). See
  BENCHMARKS.md.

## What's new in v1.6

- **Performance phase** (BENCHMARKS.md): static JSON dispatch
  1003->~390ns (9->3 allocs), param dispatch 484->285ns,
  epoll inline ~19k->~30k req/s (parity with goroutine engine/Fiber
  on shared-VM workload). Nested-map static routing, stack segment/
  param buffers, manual-escape JSON encoder, Content-Type fast field,
  pooled response buffers, header slice reuse, bytes-based reactor
  parser, epoll direct-fd writes. 15s soak: 457k reqs, 0 errors,
  1.8MB heap after GC.

## What's new in v1.5

- **ChaCha20-Poly1305 from scratch** (RFC 8439 vectors pass) — QUIC now
  supports all three TLS 1.3 suites (AES-128/256-GCM + ChaCha);
  AES-256 HKDF now correctly uses SHA-384.
- **WebSocket over HTTP/3** Extended CONNECT (RFC 9220) streaming dispatch.
- **gRPC trailers**: `c.SetTrailer` on HTTP/1.1 (chunked), HTTP/2, HTTP/3;
  gRPC status sent as trailer per spec.
- **Windows IOCP reactor** (compile-verified; runtime needs Windows host).
- **Metrics + tracing**: Prometheus `MountMetrics`, `MetricsMiddleware`,
  W3C traceparent `TracingMiddleware` + `SetTracer` hook.
- **HTTP node**: auth types (bearer/basic/apiKey/digest), pagination,
  headers/body templates, `http.request` alias.
- **Editor/admin**: node-type catalog with config fields, credentials
  CRUD UI, pinned test data, execution replay.
- **Parallel branch isolation**: cloned Ctx per branch, merged at join;
  thread-safe Var/Output/Locals.
- **Deployment**: `deploy/Dockerfile`, `deploy/vayu.service`,
  `deploy/config.example.json`, `LoadFileConfig` + env overrides.

## What's new in v1.4

- **workflow.execute** (sub-workflow node), **logic.forEach** (run a
  sub-workflow per item), **data.batch** (chunking).
- **Persistent KV store**: `app.OpenKV(path)` + `kv.set/get/delete`
  nodes (atomic JSON file persistence).
- **SQL nodes**: `app.RegisterDB(name, *sql.DB)` + `sql.query` /
  `sql.exec` (driver stays the app's choice — zero-dependency kept).
- **Error workflows**: `app.OnWorkflowError(name)` runs on any
  workflow failure with error/workflow/executionId vars.
- **WebSocketTrigger** (workflow per message) and **SSETrigger**
  (stream app events to SSE clients).

## What's new in v1.3

- **Extended built-in nodes**: data.filter/map/merge/split/join/sort/
  aggregate/csvParse/number, encoding.base64(+decode), crypto.uuid/
  random, url.parse, cache.set/get, queue.push, email.send (SMTP).
  `$item` expression root for filter/map.
- **More triggers**: WebhookTrigger (workflow on a path, any method),
  FileWatchTrigger, HTTPPollTrigger (change detection), RSSTrigger
  (new-item detection) — alongside cron/interval/event/queue.

## What's new in v1.2

- **QPACK encoder dynamic table**: responses insert/reference dynamic
  entries when the client advertised capacity (client SETTINGS parsed;
  encoder instructions on stream 7). Roundtrip-tested vs the decoder.
- **More built-in workflow nodes**: data.transform, logic.switch
  (value routing), crypto.hash, time.now, text.template, file.read,
  file.write, data.jsonParse, data.jsonStringify. Template/expression
  evaluation helpers `EvalTemplate`/`RenderTemplateString`.
- **API.md** reference summary.

## What's new in v1.1

- **io_uring reactor engine** (`Config{Reactor: "io_uring"}`): raw ring
  accept/recv completions, worker dispatch, automatic epoll fallback
  when ring setup is blocked (sandbox/old kernel) — fallback verified
  serving here; ring path needs a host where io_uring is permitted.
- **kqueue reactor** for macOS/BSD (same model as epoll), Windows
  build fixed (goroutine engine + clear reuseport error). Cross-builds
  verified: linux/darwin/windows.
- **QUIC pacing**: token bucket at cwnd/smoothedRTT for app-space
  packets (RFC 9002 §7.7).

## What's new in v1.0

- **Hardening**: fuzz targets for every wire parser (QUIC frames/long
  header, QPACK decode/encoder-stream, Huffman, expressions, HTTP/1.1
  request parser, workflow JSON). Fuzzing found and fixed a QPACK
  decoder panic on truncated blocks; regression corpus kept in
  `testdata/fuzz`. All targets pass 12-15s fuzz runs.
- **Load shedding**: `Config.MaxConns` caps concurrent TCP connections
  (503 + Retry-After beyond the cap).
- **Production example** (`examples/production`): graceful SIGTERM
  shutdown, timeouts, connection cap, auth-protected admin, H1+H2+H3.
- **Soak**: 6 back-to-back load runs, 28.8-32.9k req/s, zero errors.

## What's new in v0.9

- **QPACK dynamic table decoder**: encoder-stream instructions (set
  capacity, insert literal/name-ref, duplicate), RIC reconstruction,
  dynamic + post-base indexed/literal references, eviction, decoder
  acknowledgements (Insert Count Increment, Section Ack). Enable with
  `Config.QPACKCapacity` (default 0 = static only).
- **Connection migration**: known SCID from a new address migrates the
  connection, PATH_CHALLENGE re-validation, anti-amplification reset.

## What's new in v0.8

- **Performance**: parser fast paths (origin-form target without
  url.Parse, ReadSlice line reading, method/header interning), coarse
  deadline syscalls. Now at **parity with Fiber within noise** and
  ~20% ahead of Gin/stdlib on this box (BENCHMARKS.md, 3 runs each).
- **QUIC datagrams** (RFC 9221): `app.HandleDatagram(...)` with reply
  sender; max_datagram_frame_size advertised.
- **QUIC key update** (RFC 9001 §6): read-side phase-flip detection,
  secret rotation, write-key rotation in response.

## What's new in v0.7

- **Durable resume restores state**: journal step records snapshot
  vars/outputs; `ResumeWorkflow` restores them and skips completed
  nodes (verified: completed node runs once, downstream sees state).
- **JSON workflow join semantics**: `join: "all"` nodes wait for every
  incoming edge; default `any` runs on first arrival.
- **Editor**: node config editing (JSON), test-run with payload via
  `POST /admin/workflows/:name/run` returning execution + vars/outputs.
- **Template compiler**: `vayu gen-template RenderPage page.tmpl`
  generates Go render functions (escaped vars, raw, if/else) — no
  runtime template parsing.

## What's new in v0.6

- **QUIC loss recovery + congestion control**: sent-packet tracking,
  ACK-range processing, PTO retransmission (max(3×smoothedRTT, 300ms)),
  Reno-style cwnd (slow start + AIMD, halved on loss), cwnd-gated
  app-space sending.
- **Retry address validation** (`Config.QUICRetry`): HMAC tokens bound
  to client IP + original DCID, RFC 9001 integrity tag.
- **0-RTT**: early-data keys/packets handled, session tickets with
  early data when `Config.QUICMaxEarlyData > 0`.
- **Parser interning** for methods/common headers (fewer allocations).
  Bench on this box: Vayu ~30.9k vs Fiber ~35.9k, Gin ~27.2k,
  stdlib ~28.0k req/s.

## What's new in v0.5

- **HTTP/3 server transport**: QUIC v1 over UDP, TLS 1.3 via
  `crypto/tls` QUIC API, packet protection + header protection, ACKs,
  anti-amplification budget, stream reassembly, QPACK (static table +
  Huffman), SETTINGS/control streams, dispatch into the same handlers.
  `app.StartHTTP3(":8443", "cert.pem", "key.pem")` — see
  `examples/http3`. Verified end-to-end over UDP loopback with an
  in-repo QUIC client test. Scope limits in STATUS.md (no Retry/0-RTT/
  migration/datagrams yet; QPACK dynamic table disabled by SETTINGS).

## What's new in v0.4

- **QUIC/HTTP3 foundations**: varint codec, long-header parser, Initial
  key derivation verified against RFC 9001 Appendix A vectors, AEAD
  seal/open, header-protection mask, frame codec (CRYPTO/STREAM/MAX_*),
  HTTP/3 frame codec, QPACK static-table encode/decode. Full transport
  integration is the remaining phase (STATUS.md).
- **io_uring foundation**: raw ring setup + NOP completion probe
  (`vayu doctor`); sandbox kernels may block it (EPERM), reported clearly.
- **ACME auto-renewal**: `CertManager` with expiry-aware renewal loop and
  hot-swapping `tls.Config`.
- **WebSocket over HTTP/2** Extended CONNECT path (RFC 8441).
- **Editor**: connect-mode edge drawing (port + condition), delete node.
- **CLI**: `cmd/vayu` — version, doctor, gen-dispatch code generation.
- **Perf**: Ctx pooling, allocation-light response writer.

## What's new in v0.3

- **Epoll reactor** (Linux): `Config{Reactor: "epoll", Cells: -1}` —
  raw epoll + accept4 multiplexing, no goroutine per idle connection,
  keep-alive/chunked/QUERY/WS/SSE supported. Best for many idle/long-lived
  connections; the default goroutine engine is still faster for hot
  keep-alive request throughput on this box (see BENCHMARKS.md).
  `ReactorInline: true` runs handlers on the reactor goroutine.
- **Durable resume**: journal records per-step completion;
  `app.ResumeWorkflow(ctx, def, executionID)` skips completed nodes.
- **ACME client** (RFC 8555 http-01): `app.ObtainCertificate(...)` +
  `ACMEChallengeHandler()` — JWS/thumbprint/challenge unit-tested;
  live-CA issuance needs a public domain (staging first).
- **Editor**: drag nodes, add nodes, save workflow from `/admin/ui`.
- **Fragment cache**: `c.RenderCached(name, data, ttl)` + invalidation.

## What's new in v0.2

- **Cells**: `Config{Cells: -1}` = SO_REUSEPORT multi-acceptor sharding (Linux).
- **Triggers**: cron (`app.Schedule`, `Flow.OnCron`), interval (`app.Every`),
  events (`app.OnEvent`/`Emit`), queues (`Publish`/`Consume`); JSON workflows
  activate `schedule.cron` / `schedule.interval` / `event.emit` triggers.
- **Durable journal**: `app.EnableJournal(dir)` append-only execution log,
  `IncompleteExecutions()` for crash detection/replay.
- **Credentials**: AES-256-GCM encrypted store, referenced by name from
  workflow nodes (api.httpCall injects Bearer automatically).
- **Visual editor**: `MountAdmin` now serves `/admin/ui` — SVG node/edge
  graph, executions, node palette. No external assets.
- **gRPC helpers**: `app.GRPC`, frame encode/decode, status helpers.
- **SendFile streaming** via io.Copy/sendfile; fast-path Map JSON encoder;
  cached Date header; lazy Ctx maps.

## Benchmarks (this build, AMD EPYC, Go 1.24)

```
BenchmarkRouterStatic   105.7 ns/op    8 B/op   1 allocs/op
BenchmarkRouterParam    544.4 ns/op  216 B/op   6 allocs/op
```
Reproduce: `go test -run=NONE -bench=. -benchmem .`
Full-server comparison vs Fiber/Gin/stdlib: see [BENCHMARKS.md](BENCHMARKS.md)
(Vayu ahead of Gin/stdlib, ~7-10% behind Fiber on this box — published honestly).

## Development

```bash
go test ./...     # unit + integration tests (H1, H2/TLS, WS, SSE, workflow...)
go vet ./...
go build ./...
```

Requires Go 1.24+. No other dependencies, ever — that is the point.

## License

MIT — see [LICENSE](LICENSE).
