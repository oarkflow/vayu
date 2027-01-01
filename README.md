# Vayu

A zero-dependency, multi-protocol HTTP server framework for Go:
Fiber-like API, fast compiled router, n8n-style workflow/DAG pipelines,
server-rendered pages, WebSocket, SSE, raw TCP/UDP — **standard library
only** (`go.mod` has no `require` lines).

> Status: v7.3.6 (Kavach security release + high-concurrency transport + connection-churn + c50 latency fixes). See [docs/STATUS.md](docs/STATUS.md) for exactly what
> is implemented and tested vs. the honest limits (io_uring multishot
> runtime and external HTTP/3 interop still need validation on real
> hardware; HTTP/3/QUIC itself is implemented — see `examples/http3`).
> The full target architecture is in
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

```go
package main

import (
	"log"

	"github.com/oarkflow/vayu"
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
go run ./examples/kavach     # caps + sealed fields + transparency ledger
go run ./examples/api        # REST API + QUERY/EXCHANGE + OpenAPI + admin
go run ./examples/pages      # server-rendered pages
go run ./examples/chat       # WebSocket chat + SSE feed
go run ./examples/workflow   # workflow DAG: branch/parallel/retry/JSON
go run ./examples/all-methods
go run ./examples/tcp-udp
# Nested-module examples (own go.mod, newer Go required — see examples/README.md):
cd examples/automation && go run .  # workflow/broker/rules/tcpguard/wasm/ws/sse/cron/editor
```

## Kavach security (v7.3.0)

No ambient authority, no bearer secrets, no readable data by default, no
silent trust — opt-in per route/group, lean path untouched otherwise:

- **Caps** — attenuated capabilities (HMAC macaroon + Ed25519 chains,
  closed typed caveats, monotonic narrowing): `vayu.Require(CapSpec{...})`,
  `c.Cap(...)`, `cap.Attenuate(...)`, `c.Fetch(childCap, req)`, route
  authority manifest + `cmd/vayu-manifest` widening diff, canary caps.
- **Compartments** — WASM host-cap ABI (ungranted imports rejected at
  load), process workers (Landlock/seccomp/namespaces on Linux, honest
  `IsolationReport()`), self-sandbox, admin mTLS+cap listener, signed
  config reload.
- **Labels + Seal** — tenant/class/purpose flow checks at sinks,
  field-level AES-256-GCM sealing with AAD, blind indexes,
  per-subject crypto-shredding, cap-gated declassification.
- **Ledger** — signed Merkle transparency log (inclusion/consistency
  proofs, witness cosigning, fork detection), trust-root publication.
- **Proof transport** — TLS 1.3-only profile (PQ-hybrid inherited +
  telemetry), ECH, RFC 9421/9530 signed requests bound to the TLS
  exporter channel, DPoP, asymmetric JWT/JWKS, SPIFFE SVID mTLS,
  per-route 0-RTT replay policy, Privacy Pass, OHTTP (HPKE), DBSC,
  passkey attestation, DTLS ECDHE-PSK, MQTT topic ACLs.
- **Fail-closed foundation** — `Hardened: true` refuses to start
  without the `mw` hardener or a strong secret; internal surfaces are
  loopback-or-auth by default; one SSRF-proof egress plane; workflow
  authority is capability-scoped and signed; `WasmClientAuth` is
  retired to cooperative-client obfuscation (not attestation).

Try it: `go run ./examples/kavach && ./examples/kavach/test.sh`.
Implemented vs interface-only vs blocked-on-hardware is listed honestly
in [docs/STATUS.md](docs/STATUS.md); benchmark methodology and Kavach
overheads in [docs/BENCHMARKS.md](docs/BENCHMARKS.md). Requires Go 1.27+
(`crypto/hpke`, ML-KEM); core remains standard-library only.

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
services in the same app, and HTTP/3/QUIC (`app.StartHTTP3` /
`app.ListenHTTP3`, same handlers; `examples/http3`,
`scripts/validate/h3-interop.sh` for curl interop on a real host).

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
API (`app.MountAdmin`: loopback-only by default; use
`app.MountAdminWithAuth` for remote workflows, executions, routes, methods,
and health),
outbound `vayu.HTTPCall` for api.httpCall nodes.
Outbound requests block private and local network addresses by default; trusted
workflow nodes can explicitly set `allowPrivateAddresses: true` when internal
targets are required.

**Middleware** — all under `mw/` (core-hosted sessions/
observability/idempotency/wasm also wrapped there): Logger, Recover,
CORS, RequestID, SecureHeaders/SecurityHeaders/Helmet, Compress,
RateLimit/PerIPRateLimit, AuthBearer/AuthAPIKey/AuthFunc/BasicAuth/
JWTAuth/APIKeyAuth/RequireAuth/RequirePermission, CSRF, Timeout,
CacheControl/NoCache/ResponseCache, IPAllow/IPDeny, Maintenance,
APIVersion/VersionMiddleware, AuditLog, ConcurrencyLimit/
AdaptiveConcurrency/CircuitBreaker/Chaos/Coalesce, Rewrite, redirects,
MethodOverride, BodyLimit, ResponseTime, RealIP, BotGuard, I18n,
Metering, SkipAuth, Sessions, Idempotency, WasmTransform, metrics/
tracing/request-logger. Every one: config struct + functional options
+ honored Skip/Enabled/ErrorHandler (see v4.6 notes).

**Production basics** — graceful shutdown, read/write/idle timeouts,
header/body limits, panic recovery, TLS (SNI/mTLS via
`StartTLSConfig`), structured errors, health endpoint.

## What's new in v7.2.2 (deep-audit fixes)

A deep audit of the v7.2.1 ZIP found two destructive bugs, eight
first-run breaks and stale docs; all are fixed here, with regression
tests:

- **`vayu new` no longer overwrites.** It refuses an existing
  non-empty directory (explicit `-force` to overwrite), validates the
  app name (no flags/path traversal — `vayu new --help` used to create
  a `--help` directory), and checks every write error.
- **`scripts/validate/h3-interop.sh` never touches your certs.** It
  builds and runs the HTTP/3 example from a temp directory with a
  throwaway certificate; pre-existing `cert.pem`/`key.pem` in
  `examples/http3/` are left alone.
- **Go version is consistent.** The root module now declares
  `go 1.24` (it always built with 1.24; the 1.27.5 pin was spurious),
  matching this README, `deploy/Dockerfile` and the `vayu new`
  scaffold. Nested modules declare their real dependency-driven
  minimums: `middlewares/authz` and `examples/all-features` Go 1.26.2+,
  `examples/enterprise` Go 1.26.3+, `examples/automation` and `bench/`
  Go 1.27.4+.
- **`vayu new` scaffolds build.** The generated `go.mod` no longer
  requires an invalid `v7.2.x` version (the module path has no `/v7`
  suffix, so Go rejects those). Instead it writes a `replace` directive
  to your local Vayu checkout — detected automatically when run inside
  one, or via `vayu new <name> -vayu /path/to/vayu` — or, with no
  checkout known, a valid placeholder plus printed instructions and a
  scaffold README explaining the replace. Whether to move the module
  path to `/v7` for published versioning remains an open decision.
- **`vayu gen-dispatch` emits compilable code** against the `vayu.Ctx`
  interface (`c vayu.Ctx`, `c.Method()`/`c.Path()`), guarded by a test
  that compiles the generated output.
- **First-run docs fixed:** nested-module examples documented with
  `cd examples/<name> && go run .`; certificate generation steps added
  to the `http3` and `production` READMEs (plus the HTTP/3-curl caveat
  in `http3`'s own README); `deploy/` aligned (Go version, mounted
  certs, port 8443 TCP+UDP, `VAYU_ADDR`/`TLS_CERT`/`TLS_KEY` honored by
  the production example and the systemd unit — see
  [deploy/README.md](deploy/README.md)); validate scripts hit
  `/healthz`, not `/health`.
- **CLI help behaves:** `vayu --help|-h|help|--version` exit 0 with
  complete usage (including `new` and `routes`); `vayu doctor --help`
  prints help instead of running; bare `vayu-release` creates nothing
  and exits non-zero (pass `-build`, `-genkey` or `-verify`).
- **Examples/docs hygiene:** all 24 examples have README + `test.sh`
  (added for `hardened`, `cluster`, `dtls-check`, `enterprise`,
  `security-wasm`, `webtransport`; empty `examples/data/` removed);
  `examples/README.md` table is complete; `exchange`/`protocols`
  `test.sh` assert real responses; `dtls-cert` refuses to overwrite an
  existing certificate file; `make examples` builds every root-module
  example and `make lite` really passes `-tags vayu_lite` (the lite
  `MQTTBroker` stub also gained the real broker's exported fields, so
  applications compile unchanged under the tag, as documented).

## What's new in v6.6 (streaming files + examples)

- c.MultipartReader() streaming parts, c.StreamUploadToFile()
  bounded-memory upload to disk, SaveStream().
- Download/SendFile sendfile streaming, c.Stream chunked.
- examples/streaming-files (README+test.sh), verified 1MB
  upload/download/stream byte-identical. (There are now 24 examples,
  each with README + test.sh — see examples/README.md.)

## What's new in v6.5 (protocol reliability audit)

The v5.9–v6.4 protocol additions shipped fast and were audited
principle-wide; they were not reliable yet. Fixed, with raw-wire
tests (`protocols_test.go`, run under `-race`):

- **MQTT**: QoS>0 forwards previously kept the publisher packet ID
  inside the payload (subscriber corruption); no wildcard matching;
  unbounded remaining-length allocation; publish-before-CONNECT
  accepted; subscriptions leaked on disconnect; QoS 2 delivered
  before PUBREL (not exactly-once). Now: CONNECT-first + optional
  `Auth` + last-will, `+`/`#` filters, multi-topic
  subscribe/unsubscribe, retained messages, QoS 0/1/2 both
  directions, per-client write locking, keepalive, packet cap
  (`MaxPacketBytes`, default 1 MiB), client-ID takeover.
- **CoAP**: only the first Uri-Path segment was recognized (option
  deltas are cumulative), token dropped, NON answered as ACK, every
  method answered 2.05, handler panic killed the server. Now:
  cumulative + extended options, Uri-Query, token/MID echo, CON→ACK
  / NON→NON, method success codes, 5.00 on panic,
  `ServeCoAPContext` for shutdown.
- **DoH**: padded base64url rejected, POST content-type checked
  against the response header (never fired), nil resolver panicked.
  Now all validated.
- **Streaming**: empty `WriteStream` emitted the terminating
  0-chunk; double `EndStream` corrupted keep-alive; streamed
  headers were injection-prone; H2 trailers on a streamed body
  dispatched the handler a second time and hung the first; the H2
  body queue could stall the whole connection read loop. All fixed.
- **gRPC stream**: compressed-flag messages now rejected,
  send-after-close errors, `CloseSend` idempotent. WebTransport
  session is documented as in-memory only (no wire protocol).
- New `examples/protocols` (MQTT + CoAP + DoH + stream echo).
- Honest remaining: H3 early dispatch (wire collects DATA first),
  CoAP DTLS (plugin hook only, no silent plaintext), io_uring
  multishot runtime and external H3 interop need real hardware;
  MQTT persistent sessions / MQTT 5 not included.

## What's new in v6.4.0 (HTTP/2 reliability audit)

- The v5.8 custom HTTP/2 server was audited principle-wide and was
  not yet reliable: it ignored client flow-control windows (sent a
  200 KB response on a 64 KB window), `MaxBodyBytes` /
  `MaxHeaderBytes`, stream-state rules and all deadlines. Fixed:
  outbound flow control (connection + stream windows, client
  SETTINGS initial-window/max-frame, WINDOW_UPDATE overflow),
  inbound flow-control enforcement, 413/431 limits, max concurrent
  streams (`Config.HTTP2MaxConcurrentStreams`, default 250,
  REFUSED_STREAM beyond it), pseudo-header / uppercase /
  connection-header validation, content-length mismatch, HPACK
  bounds (index 0, table-size cap, integer overflow, decoded-size
  cap), CONTINUATION interleaving, idle/write deadlines, handler
  panic recovery per stream. Raw-frame tests in `http2_test.go`,
  verified live with curl h2c (200 KB response) and a raw client
  holding the default window (exactly 65535 bytes, then stall).
- Honest limits: inbound trailers are validated, not surfaced to
  handlers; extended CONNECT is a marker (`:protocol` in Locals),
  WebSocket-over-H2 is not wired; no server push.

## What's new in v6.4

- CoAP DTLS entry point with explicit plugin transport hook
  (no silent plaintext fallback).

## What's new in v6.3

- MQTT QoS1 PUBACK + QoS2 PUBREC/PUBREL/PUBCOMP handshake.

## What's new in v6.2 (folder cleanup + H3 stream API)

- Docs moved to docs/ (API, ARCHITECTURE, BENCHMARKS, STABILITY,
  STATUS); README stays root. Go package files stay root by Go
  rule (same package); subpackages: mw/, json/, cmd/,
  examples/, deploy/, docs/.
- H3 BodyReader parity when StreamRequestBody (wire still
  collects DATA before dispatch; documented).

## What's new in v6.1 (remaining implemented)

- HTTP/2 request-body streaming: dispatch on headers, DATA frames
  feed BodyReader via buffered chanReader, MaxBody enforced,
  verified curl h2c echo. H3 body buffered (documented).
- MQTT 3.1.1 broker, CoAP server, DoH handler, gRPC stub codegen,
  vayu_lite build tag + make lite.
- io_uring multishot: probe exists; runtime needs real Linux host
  (sandbox EPERM), epoll fallback verified.

## What's new in v6.0 (enhancements implemented)

- gRPC streaming Recv/Send over stream r/w, WebTransport session
  datagram API, OCSP stapling + ECH config (TLSHardening),
  StreamRequestBody auto-selects goroutine transport,
  parser smuggling conformance corpus, Makefile lite target.
- Honest: H2/H3 request-body streaming + io_uring multishot +
  build-tag pruning remain (need dedicated hardware/audit).

## What's new in v5.9 (stream read/write)

- Stream read: Config{StreamRequestBody:true}, c.BodyReader()
  incremental chunked/CL, cap enforced while streaming.
- Stream write: c.ResponseWriter()/WriteStream/EndStream;
  c.Stream() truly chunked/backpressured (was whole-buffered).

## What's new in v5.8 (completely custom server)

- NO net/http stdlib server anywhere: HTTP/2 implemented from
  scratch (frames, HPACK static+dynamic+Huffman, streams, flow
  control, SETTINGS/PING/GOAWAY/RST, trailers), verified with
  curl nghttp2 h2c + POST echo. Removed http.Server, ServeHTTP,
  FetchHandler, StdRequest; Fetch() is socket-free custom dispatch.
  Own status-text/canonical-header/date-format tables.
  Remaining net/http: outbound client calls + app.Test input only.

## What's new in v5.7 (P2, single ZIP all changes)

- HNSW-lite vector index, secret store with rotation,
  conformance tests incl extensible transport registry.
  All P0+P1+P2 future-proof items implemented or plugin-pointed
  with honest limits in docs/STATUS.md.

## What's new in v5.6 (P1)

- ORM migrations + DDL generation, admin dashboard, passkey
  credential store + ES256 assertion verification.

## What's new in v5.5 (extensible transport + P0)

- Extensible transport: Transport interface + RegisterTransport;
  built-ins epoll/io_uring/goroutine/cells/memory, custom via
  Config.Transport. Fallback chain preserved.
- PluginInfo compat check, typed extension registry with lifecycle,
  middleware ordering metadata + validation, typed event bus + DLQ,
  config schema validation, PBKDF2-HMAC-SHA256 passwords,
  docs/STABILITY.md semver/ABI policy.

## What's new in v5.4 (client audit fix)

Post-v5.3 audit of the robust client found real gaps; fixed
principle-wide, API compatible (exported fields still work):
- Every client parameter configurable: `ClientConfig` + functional
  options (`ClientMaxConcurrent`, `ClientCBThreshold`, ...),
  incl. transport pool/dial/TLS timeouts.
- Retries/hedging/failover never duplicate non-idempotent requests
  (POST/PATCH) unless `IdempotencyKey` is set or
  `RetryNonIdempotent` is enabled.
- Circuit breaker half-open admits exactly one probe (no thundering
  herd after cooldown); `CircuitState` reports half-open.
- `DoBalanced` fails over to the next endpoint on error/open
  circuit/5xx; bulkhead has FIFO queue + `QueueTimeout`;
  `DoAll` uses a bounded worker pool.
- SSRF guard covers resolved DNS and redirect targets, scheme
  allowlist, `MaxResponseBytes` cap (default 32 MiB), Retry-After
  honored, hedged loser cancelled. Race-tested client tests.

## What's new in v5.3 (robust client + perf)

- Robust client: parallel DoAll, per-host circuit breaker,
  retries+jitter, bulkhead MaxConcurrent, hedging, round-robin
  DoBalanced, connection pooling, SSRF guard, stats.
  examples/client with README + test.sh, client tests.
- Response fast path for 200 keep-alive no-extra-headers.

## What's new in v5.2 (performance)

- Profiled hot path (73% syscall): single-read dispatch (no extra
  EAGAIN read), read directly into buffer (no tmp copy), atomic
  Date cache (no mutex per request), lazy RemoteIP, direct fd
  write, single reactor cell default. No profiles, vayu.New()
  fast by default. Micro: router 43ns, static text 124ns,
  JSONBuilder 156ns, full cycle 842ns, all 0 B/op 0 allocs.

## What's new in v5.1

- No profiles. Single vayu.New() is fast by default: Linux epoll
  reactor + inline handlers + reuseport cells (opt out with
  Reactor: "goroutine"). All fh-parity features included.
  Single ZIP with all changes.

## What's new in v5.0 (fh parity + performance)

- All fh-parity phases A-C (profiles, prefork, budgets, SLO,
  audit ledger, compliance, codecs, client, middleware pack,
  OpenAPI 3.1/Swagger, ClusterKV, durable queue/DLQ, resumable
  uploads, REF, FHX) + reactor hot-path optimizations
  (cached debug flag, buffer reuse, lazy RemoteIP, direct fd write).
- Benchmark vs fh v0.0.39 (shared VM): gap narrowed from
  ~49% to ~5-8%; fh still ahead on this VM. Dedicated-hardware
  external-load test required for definitive claim.

## What's new in v4.9 (fh parity phase C)

- ClusterKV with CAS/Mutate/TTL; durable queue + inbox dedup + DLQ;
  resumable uploads (offset protocol); REF typed-fact DAG;
  FHX replayable exchange frames.

## What's new in v4.8 (fh parity phase B)

- Middlewares: Bulkhead, Backpressure, Slowloris, FetchMetadata,
  HostGuard, HTTPSignature (RFC 9421-style), ContentDigest,
  TenantLimit, SlidingWindowLimit, Favicon, ServerTiming, DeviceAuth.
- OpenAPI 3.1 generation + Swagger UI mount (/openapi.json, /docs).

## What's new in v4.7 (fh parity phase A)

- Prefork +
  SIGHUP zero-downtime rolling restart; hierarchical request
  budgets; SLO tracker with burn rate; Merkle audit ledger;
  compliance profiles + evidence endpoints; XML/CSV/NDJSON
  codecs; outbound HTTP client (retries/jitter/SSRF guard).

## What's new in v4.6 (middleware configurability audit fix)

A post-v4.5 audit found the "every middleware configurable" claim was
not fully true; v4.6 fixes it principle-wide and proves it with tests:

- **Skip/Enabled now actually honored everywhere.** Previously defined
  but ignored in Recover, Compress, RateLimit, Timeout, BasicAuth,
  IPAllow/IPDeny, Maintenance, APIVersion, AuditLog, ConcurrencyLimit,
  PerIPRateLimit, BotGuard, Chaos, AdaptiveConcurrency, Rewrite,
  WWW/TrailingSlash redirects, MethodOverride, NoCache (dropped its
  base config), ResponseTime, RealIP, VersionMiddleware. Table-driven
  tests prove Skip + Enabled(false) bypass for 40 middlewares.
  ErrorHandler now used via `cfg.fail` wherever a middleware produces
  its own error (incl. PerIPRateLimit message, BasicAuth); Compress
  honors `Types` content-type filter.
- **Previously bare middlewares now configurable:** AuthBearer /
  AuthAPIKey / AuthFunc (`AuthBearerWithConfig` etc.: header, scheme,
  message, status, challenge, locals key; original signatures kept),
  RequirePermission (locals key/message/status), CircuitBreaker
  (`Middleware(opts...)`/`MiddlewareWithConfig`), I18n (header/query/
  cookie, locals keys), MeteringMiddleware (metric names),
  SecurityHeaders (options + Skip/Enabled + nosniff/XSS values),
  SkipAuthMiddleware (locals key), StaticPrecompressed (encodings).
  Plus status/message/header fields added across existing configs
  (Helmet/SecureHeaders header values, CSRF safe-methods/auth-headers,
  adaptive thresholds, redirect scheme/prefix, version headers...).
- **Core middlewares configurable:** `vayu.Idempotency(opts...)`
  (header, exempt methods, replay header, key fn), `WasmTransform`
  (memory offset, messages, statuses), `MetricsMiddleware` /
  `TracingMiddleware` / `RequestLogger` / `PrometheusMiddleware` /
  `SpanTracingMiddleware` (headers, metric names, skip paths),
  `Sessions(cfg, opts...)` (all fields + Skip/Enabled).
- **Config tree expanded:** `middlewares.Configure(app)` now covers
  every middleware with scalar parameters (logger format, recover
  message, secure/security headers, compress, timeout, cache control,
  basic-auth realm, JWT header/scheme, response cache, helmet, IP
  allow/deny, maintenance, API version, concurrency, per-IP limit,
  bot guard, API-key/auth-bearer/auth-api-key headers, require-auth/
  permission, chaos, adaptive, coalesce, rewrite/redirect statuses,
  method override, body limit, no-cache, response time, real IP,
  version, idempotency, sessions, i18n, metering, skip-auth, circuit
  breaker, audit log) under `middlewares.<snake_name>.<field>`, each
  honoring `.enabled`; call-site options override. Non-scalar params
  (users, rules, functions, stores, token lists) stay at call site.
- **Version single source of truth:** `vayu.Version` = "7.3.6" (SBOM
  previously hardcoded 3.4.0, MCP 3.1.0; CLI/banner/docs now agree).
- Bug fix found by new tests: `Ctx.HasResponseHeader` stayed true on
  pooled contexts after first use (broke repeat Compress).

## What's new in v4.5 (middleware config phase 3)

- Configurable: Rewrite, HTTPS/WWW/TrailingSlash redirects (status),
  MethodOverride (header/form), BodyLimit, NoCache, ResponseTime,
  RealIP (+WithConfig), VersionMiddleware, Chaos, AdaptiveConcurrency,
  Coalesce (key fn/methods), BotGuard (blocklist), APIKeyAuth (header),
  RequireAuth (message/redirect). ALL middlewares now configurable.
- Config-tree layer: `middlewares.Configure(app)` reads
  middlewares.* from config/middlewares.go + .env (CSRF, RequestID,
  RateLimit, CORS); call-site options override. Option tests included.

## What's new in v4.4 (middleware config phase 2)

- Configurable: BasicAuth (realm/users/locals), JWTAuth
  (header/scheme/locals), ResponseCache (key fn/methods/header),
  Helmet, IPAllow/IPDeny (+WithConfig), Maintenance (+WithConfig,
  status/message), APIVersion, AuditLog, ConcurrencyLimit,
  PerIPRateLimit — all with Skip/ErrorHandler/Enabled.

## What's new in v4.3 (middleware config phase 1)

- Every middleware configurable: Config struct + functional options
  + shared Skip/ErrorHandler/Enabled. Phase 1: Logger, Recover,
  CORS (+CORSWithConfig), RequestID, SecureHeaders, Compress,
  RateLimit, Timeout, CacheControl, CSRF (+CSRFWithConfig) —
  every parameter (cookie/header/form names, sameSite, secure,
  generator, trust-incoming, level, key fn, message...).

## What's new in v4.2 (config/ files)

- Configuration split across files: `config/app.go`, `server.go`,
  `database.go`, `cache.go`, `auth.go` — each registers its section
  via `vayu.RegisterConfig("app", ...)` in init(); blank-import
  `_ "myapp/config"`. Template shown in examples/env/config/. Explicit Config.Defaults override registered keys.

## What's new in v4.1 (config tree, dot notation)

- Defaults tree with env-bound leaves + dot-notation access:
  `Defaults: vayu.Map{"app": vayu.Map{"debug": vayu.FromEnv("APP_DEBUG", false)}}`,
  `app.ConfigBool("app.debug")`, ConfigString/Int/Float/Duration,
  ConfigGet/Has/All/Set. Missing .env keys use defaults; env values
  parsed to the default's type; re-resolves on .env reload.

## What's new in v4.0 (.env config + reload)

- `Config{EnvFile: ".env", EnvReload: true}`: loads .env initially,
  watches it, and reloads the ENTIRE application on change (env,
  config, rendering/views, OnConfigReload hooks, listener restart).
- Robust parser (export/quotes/escapes/comments/${VAR}), typed
  getters Env/EnvInt/EnvBool/EnvDuration, RequireEnv validation.
- Robust rendering config via VAYU_VIEWS_DIR/VAYU_LAYOUT with atomic
  template swap; invalid .env/templates keep previous config, app
  stays up. Example in examples/env, verified live.

## What's new in v3.9 (middlewares folder + naming cleanup)

- ALL middlewares moved to `middlewares/` package
  (`github.com/oarkflow/vayu/middlewares`): core, security, harden,
  resilience, rewrite/versioning, CSRF + wrappers for
  sessions/observability. Importing it enables Config{Hardened:true}.
  Usage: `app.Use(middlewares.CORS())`,
  `app.Get("/login", middlewares.Skip(h))`.
- Naming cleanup everywhere: v2-v13 test files renamed by feature
  (quic/http3/qpack/nodes/observability/...), Logger2->StructuredLogger,
  Tracer2->SpanTracer, Metrics2->PrometheusMiddleware, SLogger->SimpleLogger.

## What's new in v3.8 (Skip, WASM runtime, versioning, cleanup)

- No PublicPaths: public routes use Skip middleware —
  `app.Get("/login", vayu.Skip(handler))` or `route.SkipAuth()`.
- Secured WASM plugin runtime: zero-dep interpreter, capability
  allowlist for host imports, fuel limit, memory cap + bounds checks;
  `WasmTransform` for secured request/response transformation.
- API versioning lifecycle: VersionGroup, Deprecate/Sunset headers
  (RFC 8594), 410 after sunset, header version negotiation.
- Middleware pack: Rewrite (exact+regex), HTTPS/WWW/trailing-slash
  redirects, MethodOverride, BodyLimit, NoCache, ResponseTime, RealIP.
- File cleanup: wave1-4/core2/middleware2/nodes2/observability2/
  perf2 merged/renamed to mcp_typed_sdk, ai_realtime, platform,
  resilience, request_core, middleware, nodes, observability.

## What's new in v3.7 (hardened flag + auth example)

- `Config{Hardened: true, AuthSecret: "..."}`:
  one flag secures the ENTIRE app — security headers, bot guard,
  per-IP rate limit, signed HttpOnly session cookies, CSRF, and
  default-deny authentication (session OR API key OR JWT) on every
  page + API endpoint except Skip() routes. Audit logging +
  auth_denied metric. Or `app.Harden(HardenConfig{...})`.
- Helpers: `LoginUser`, `LogoutUser`, `CurrentUser`, `RequireAuth`.
- `examples/auth`: proper session+cookie auth (register/login/
  lockout/CSRF/remember-me/protected API/logout) with README+test.sh,
  verified live end-to-end.

## What's new in v3.6 (cookies/session/store)

- `Store` interface (Get/Set/Delete/Has/Keys/Clear + TTL):
  MemoryStore (default, janitor, eviction), FileStore (atomic JSON
  files), NullStore; plugins add Redis/SQL/S3. `app.Store()`.
- Cookies complete: `c.Cookies()`, `ClearCookie`, signed cookies,
  AES-256-GCM encrypted cookies.
- Sessions complete: `app.Sessions(SessionConfig{...})` middleware,
  `c.Sess()` rich object (Get/Set/Delete/Flash/Regenerate/Destroy),
  TTL + idle timeout + rolling expiry, signed session cookie,
  memory/file/any-Store backends.

## What's new in v3.5 (security + examples)

- Security framework: SecurityHeaders (CSP/HSTS/COOP/COEP/CORP),
  API keys (hashed, revocable), RBAC with wildcards, brute-force
  lockout, TOTP 2FA, password policy, XSS sanitize, path-traversal
  SafePath, SSRF guard, upload magic-byte guard, webhook HMAC
  signing, token blacklist, bot guard, OAuth2+PKCE helpers, OIDC
  discovery, security.txt.
- Every example now has README.md + test.sh (curl checks);
  new examples/all-features covering security/errors/logging/
  observability/MCP/typed routes/workflow/rooms/vector/GraphQL/flags.
- Workflow Then("node-name") resolves registered nodes.

## What's new in v3.4 (Wave 4: zero-maintenance)

- SBOM generation, chaos fault injection, circuit breaker, adaptive
  concurrency (auto-tuned), request coalescing, feature flags with
  percentage rollout, per-tenant usage metering, PII redaction.

## What's new in v3.3 (Wave 3: platform)

- External plugin protocol (any language/WASI executable, JSON-lines,
  capability manifest), edge FetchHandler adapter, embedded TableDB,
  GraphQL endpoint with resolvers, CRDT LWW sync map.

## What's new in v3.2 (Wave 2: AI/realtime)

- LLM provider interface + OpenAI-compatible + mock; llm.chat /
  llm.embed workflow nodes with metrics.
- Embedded vector search (cosine top-k), realtime rooms/presence,
  QUIC datagram room routing (WebTransport-style).

## What's new in v3.1 (Wave 1: unique)

- MCP server built-in (`app.MountMCP("/mcp")`): routes as AI tools.
- Typed routes `vayu.GetT[Req,Res]` / `PostT` with schema registry.
- TypeScript SDK generation, `/.well-known/vayu` manifest,
  OTLP trace exporter.

## What's new in v3.0 (single ZIP: everything)

- **Error framework**: `AppError` (code/category/status/cause/fields/
  stack/retryable), error-code registry for plugins, `NewError/Wrap`,
  `ErrorCode/ErrorStatus/IsRetryable/IsClientError`, error-handler
  chain `app.OnErrorHandler`, problem+json rendering.
- **Logging framework**: `Logger2` levels/structured fields/sampling/
  child loggers, sinks: console, rotating file, ring buffer;
  `LogSink` plugin point; `app.RequestLogger()` access logs.
- **Monitoring/observability**: `Metrics` counters/gauges/histograms
  with labels, Prometheus exposition `app.MountPrometheus("/metrics")`,
  runtime collector, `Collector` plugin point; `Tracer2` spans with
  `SpanExporter` plugin point (OTLP via plugin), tracing middleware;
  alert rules. All zero-dependency, all plugin-extensible.
- Everything from v2.4-v2.9 phases included in this single ZIP.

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

- **`github.com/oarkflow/vayu/json`** — lightweight drop-in replacement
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
  docs/BENCHMARKS.md.

## What's new in v1.6

- **Performance phase** (docs/BENCHMARKS.md): static JSON dispatch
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
- **docs/API.md** reference summary.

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
  ~20% ahead of Gin/stdlib on this box (docs/BENCHMARKS.md, 3 runs each).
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
  in-repo QUIC client test. Scope limits in docs/STATUS.md (no Retry/0-RTT/
  migration/datagrams yet; QPACK dynamic table disabled by SETTINGS).

## What's new in v0.4

- **QUIC/HTTP3 foundations**: varint codec, long-header parser, Initial
  key derivation verified against RFC 9001 Appendix A vectors, AEAD
  seal/open, header-protection mask, frame codec (CRYPTO/STREAM/MAX_*),
  HTTP/3 frame codec, QPACK static-table encode/decode. Full transport
  integration is the remaining phase (docs/STATUS.md).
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
  keep-alive request throughput on this box (see docs/BENCHMARKS.md).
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

## Benchmarks (measured earlier on AMD EPYC with Go 1.24; re-run on your hardware)

```
BenchmarkRouterStatic   105.7 ns/op    8 B/op   1 allocs/op
BenchmarkRouterParam    544.4 ns/op  216 B/op   6 allocs/op
```
Reproduce: `go test -run=NONE -bench=. -benchmem .`
Full-server comparison vs Fiber/Gin/stdlib: see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
(Vayu ahead of Gin/stdlib, ~7-10% behind Fiber on this box — published honestly).

## Development

```bash
go test ./...     # unit + integration tests (H1, H2/TLS, WS, SSE, workflow...)
go vet ./...
go build ./...
```

Requires Go 1.24+ for the root module (framework, CLI, and 21 of the 24
examples). No other dependencies, ever — that is the point. The nested
modules carry their dependencies' higher minimums, declared in their
own `go.mod`: `middlewares/authz` and `examples/all-features` Go
1.26.2+, `examples/enterprise` Go 1.26.3+, `examples/automation` and
`bench/` Go 1.27.4+.

## License

MIT — see [LICENSE](LICENSE).
