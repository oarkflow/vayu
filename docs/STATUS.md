# Vayu v7.1.0 — Implementation Status

Honest status against docs/ARCHITECTURE.md. Nothing below is claimed unless
it is implemented and covered by `go test ./...` or a smoke-tested example.

## v8 hardening (implemented + tested)

- Fixed retained-request-string aliasing (pinned data, dedup, replayguard,
  coalesce, ratelimit, slidingwindow, tenantlimit).
- QPACK integer bound (remote panic found by fuzzing).
- timeout middleware closes the connection after a 504 so an abandoned
  handler can never see reused read-buffer bytes; servers honor a
  handler-set `Connection: close` on every H1 engine.
- ipfilter: exact IP / CIDR / whole-octet matching (was substring prefix:
  allowlist `10.0.0.1` admitted `10.0.0.100`).
- JWTSign: negative ttl yields an expired token, not a non-expiring one.
- New fuzz targets: WebSocket, HPACK, gRPC frame, MQTT, CoAP, DTLS.
- Security middleware test suite (middlewares/security_test.go).
- Pre-existing HTTP/1.1 bug fixed: a request head split across TCP segments
  could corrupt header/path strings (bufio buffer slide under zero-copy
  views). Heads are now copied into a per-request arena
  (`head_segmentation_test.go`).
- CORS rewritten (single echoed origin + `Vary`, wildcard+credentials
  rejected, real preflights now reach the middleware chain).
- `ReadHeaderTimeout` (default 10s, 408) and `UpgradeTimeout` (slowloris).
- HTTP/2 flood defenses: PING/SETTINGS/PRIORITY/empty-DATA and RST_STREAM
  budgets (Rapid Reset, CVE-2023-44487) -> GOAWAY ENHANCE_YOUR_CALM;
  `Config.HTTP2MaxControlFramesPerSec`, `HTTP2MaxResetsPerSec`.
- Request trailers: HTTP/1.1 chunked and HTTP/2 (non-streamed bodies) via
  `c.RequestTrailer(s)`; forbidden fields filtered, count capped.
- Static files: ETag/Last-Modified, 304, single Range/If-Range/416, HEAD,
  sendfile on H1, dotfile denial (`fileserve_test.go`).
- DTLS 1.2 certificate suites ECDHE_ECDSA/RSA (P-256, AES-128-GCM-SHA256),
  handshake fragmentation, stateless HelloVerifyRequest, multi-peer
  `dtls.Listener` with caps and idle reaping; CoAP-over-DTLS serves peers
  concurrently. Verified against OpenSSL (`examples/dtls-cert/test.sh`).
- Zero-downtime upgrade: `App.Upgrade()` / SIGUSR2 re-execs with the
  listener fd inherited; old process drains (`upgrade_test.go`, 6x650
  requests, 0 failures). Unix, goroutine transport only.
- WebTransport streams: client- and server-opened bidi/uni streams plus
  datagrams (`webtransport_streams_test.go`, real QUIC handshake with the
  in-repo client). Not yet validated against a browser.
- Observability: `vayu_in_flight_requests`, `vayu_draining`,
  `vayu_protocol_events_total{event}` (`App.CountEvent`) for WebSocket
  upgrades, HTTP/3 connections, WebTransport sessions, H2 flood GOAWAYs,
  H1 read timeouts.
- `Config.WebSocketMaxMessageBytes` (default 16 MiB) and
  `WSConn.SetMaxMessage`.
- CI (`.github/workflows`), reproducible release tool with SHA256SUMS,
  CycloneDX SBOM and ed25519 signing (`cmd/vayu-release`, stdlib only).
- Docs: `THREAT_MODEL.md`, `OPERATIONS.md`; validation scripts in
  `scripts/validate/`.

### Performance profile vs hardened profile (v8.2)

Vayu runs the leanest path by default. Every defensive network limit is
**opt-in**, either one at a time or all together with `Config{Hardened: true}`:

| Setting | Default | `Hardened` |
|---|---|---|
| `ReadHeaderTimeout` | off | 10s |
| `MaxConns` / `MaxConnsPerIP` | unlimited | 100000 / unlimited |
| `MinBodyRate` | off | 1 KiB/s |
| `HTTP2MaxControlFramesPerSec`, `HTTP2MaxResetsPerSec` | off | 1000, 200 |
| `QUICMaxConns`, `QUICMaxInflight` | unlimited | 10000, 4096 |
| `WebSocketCheckOrigin` (or any `WebSocketAllowedOrigins`) | off | on |
| default-deny auth (`hardenerFn`) | off | on |

Metrics, event counters and logging are opt-in too: `CountEvent` is a no-op
until `MountMetrics`/`MetricsMiddleware` is used; no access log runs unless
the logger middleware is added. Protocol-correctness fixes are always on and
cost nothing measurable (HTTP/1 head arena, authenticate-before-migrate,
1200-byte QUIC Initial minimum, 0-RTT 425 when 0-RTT is enabled, loopback-only
guards on explicitly mounted admin/stats routes).
Example: `examples/hardened`. Throughput with defaults is at parity with the
pre-hardening code (see BENCHMARKS.md).

### Security gap closure (v8.1, implemented + tested; opt-in, see above)

- WebSocket `Origin` check against cross-site hijacking
  (`WebSocketAllowedOrigins`).
- Bounded connection admission on every transport (`MaxConns`,
  `MaxConnsPerIP`).
- HTTP/3 0-RTT replay protection (425 for unsafe methods).
- QUIC: authenticate-before-migrate (a forged packet previously redirected
  the connection), 1200-byte Initial minimum, `QUICMaxConns` + adaptive
  Retry, bounded datagram handlers.
- HTTP/2 MadeYouReset budget for server-sent RST_STREAM.
- Minimum body data rate (`MinBodyRate`); fixed a regression where the
  header timeout also capped legitimate slow uploads.
- TLS 1.2 floor and bounded handshake on `StartTLSConfig`.
- Stats/pprof, `/_vayu/*` and `/admin` are loopback-only by default.
- Metrics route labels bounded; log lines sanitized.
- `SECURITY.md`, reproducible-build CI job.

### Known limits of the v8 work

- DTLS: no retransmission, no client certificates, no DTLS 1.3, only
  P-256 / AES-128-GCM-SHA256.
- Trailers are not surfaced for streamed bodies or the reactor H1 engines.
- Upgrade does not cover the reactor/cells transports or Windows.
- Not validated on real hosts: HTTP/3 and WebTransport vs browsers/curl/
  quic-go, kqueue/IOCP/io_uring reactors at load, live ACME, long soak.
  Use `scripts/validate/`.

## Implemented and tested

- **Zero dependencies**: `go.mod` has no `require` lines; stdlib only.
- **Router**: static fast path, segment trie, params with constraints
  (int/uuid/alpha/slug/regex), wildcards, groups, host routing, named
  routes + reverse URLs, 404/405 + `Allow`, auto HEAD/OPTIONS.
- **All methods**: GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT
  QUERY EXCHANGE, WebDAV family, custom method registry with semantics.
  CONNECT tunnelling via `c.Tunnel(addr)`.
- **HTTP/1.1**: own parser, keep-alive, chunked request bodies,
  100-continue, header/body limits, timeouts, anti-smuggling checks
  (conflicting Content-Length, chunked+CL), graceful shutdown.
- **HTTP/2**: from-scratch server (no net/http), TLS ALPN `h2` + h2c
  prior-knowledge, HPACK, flow control both directions, stream-state
  validation, header/body limits, max concurrent streams, deadlines
  (raw-frame tests in `http2_test.go`, TLS integration test, curl
  h2c smoke). Inbound trailers validated and surfaced (non-streamed bodies); no push.
- **WebSocket**: RFC 6455 handshake/frames, masking enforcement,
  fragmentation reassembly, ping/pong, close, message size limit.
- **SSE**: events, comments/heartbeat, Last-Event-ID, chunked + H2 flush.
- **Raw TCP/UDP**: line helpers for TCP, datagram handler for UDP,
  declared on the same app as HTTP.
- **Workflow/DAG**: builder (Then/If/Branch/Parallel/Join/Retry/
  Timeout/Respond), condition expression language, JSON workflow
  definitions (triggers/nodes/edges/ports/conditional+error edges,
  cycle validation), custom nodes, built-in JSON node types
  (logic.if, data.set, data.validate, http.respond, auth.require,
  api.httpCall, util.log/delay/noop), execution traces.
- **Pages**: html/template rendering with auto-escaping, layouts/
  components via named templates, static files with ETag + traversal
  protection, forms, redirects, cookies.
- **API**: OpenAPI generation, management/admin API, outbound HTTPCall.
- **Middleware**: full pack under `middlewares/` + core sessions/
  observability/idempotency/wasm. Every middleware: config struct +
  functional options + honored Skip/Enabled/ErrorHandler, and
  `middlewares.Configure(app)` config-tree defaults
  (`middlewares.<name>.<field>`, call-site options override).
  Skip/Enabled bypass proven by table-driven tests (40 middlewares);
  config-tree application + override tested. See README v4.6 notes
  for the audit that found and fixed earlier gaps.
- **Robust client** (v5.3, audit-fixed v5.4): parallel DoAll
  (bounded workers), per-host circuit breaker with half-open single
  probe, retries+jitter+Retry-After (idempotent-only by default),
  bulkhead with queue timeout, hedging with loser cancellation,
  failover load balancing, SSRF guard (IP/DNS/redirect), response
  size cap, config struct + functional options for every parameter.
- **Examples**: api, pages, chat (WS+SSE), workflow, all-methods, tcp-udp,
  protocols (MQTT/CoAP/DoH/stream), and the rest under examples/.
- **MQTT/CoAP/DoH/streaming** (v6.1, audit-fixed v6.5): see README
  v6.5 notes; raw-wire tests in protocols_test.go. MQTT persistent
  sessions and MQTT 5 are implemented with bounded state and anonymous
  access disabled by default; CoAP DTLS 1.2 PSK is implemented.
  Certificate DTLS and DTLS 1.3 remain unsupported. WebTransport
  streams/capsules beyond CONNECT and datagrams are not claimed.

## Added in v2.0.0 (implemented + tested)

- Ctx interface API (breaking), zero-alloc static/param dispatch,
  zero-copy SendString, pooled JSON buffer, JSONMap, Fiber v3 bench.

## Added in v1.6.0 (implemented + tested)

- Performance phase: allocation cuts across router/JSON/response/
  parser; epoll inline at goroutine-engine parity on bench workload;
  soak run clean. See docs/BENCHMARKS.md.

## Added in v1.5.0 (implemented + tested)

- ChaCha20-Poly1305 (from scratch, RFC vectors), WS over H3, gRPC
  trailers, Windows IOCP reactor (compile-verified), metrics/tracing,
  HTTP node auth+pagination, editor pinned/replay/credentials/catalog,
  parallel branch isolation, deployment packaging + file config.

## Added in v1.4.0 (implemented + tested)

- Sub-workflow/forEach/batch nodes, persistent KV, SQL nodes,
  error workflows, WebSocket/SSE triggers.

## Added in v1.3.0 (implemented + tested)

- 16 extended built-in nodes; webhook/file/poll/RSS triggers.

## Added in v1.2.0 (implemented + tested)

- QPACK encoder dynamic table; 9 new built-in workflow nodes; docs/API.md.

## Added in v1.1.0 (implemented + tested)

- io_uring reactor engine with epoll fallback (fallback verified;
  ring runtime needs io_uring-permitted host).
- kqueue reactor (darwin cross-build verified), Windows build fixed.
- QUIC pacing token bucket.

## Added in v1.0.0 (implemented + tested)

- Fuzz targets for all parsers; QPACK truncated-block panic found+fixed.
- MaxConns load shedding; production example; soak runs zero errors.

## Added in v0.9.0 (implemented + tested)

- QPACK dynamic table decoder + acknowledgements (opt-in capacity).
- Connection migration with path validation.

## Added in v0.8.0 (implemented + tested)

- Parser/deadline performance work; Fiber parity within noise,
  ~20% ahead of Gin/stdlib (docs/BENCHMARKS.md).
- QUIC datagrams + key update.

## Added in v0.7.0 (implemented + tested)

- Resume restores vars/outputs snapshots from journal steps.
- join="all" JSON workflow join semantics.
- Editor node-config editing + test-run; admin workflow run endpoint.
- Template compiler (gen-template) with escaped/raw/if-else subset.

## Added in v0.6.0 (implemented + tested)

- QUIC loss recovery: ACK ranges, sent tracking, PTO retransmission,
  Reno cwnd with slow start/AIMD/loss halving, RTT smoothing.
- Retry (opt-in): HMAC IP-bound tokens + integrity tag; token unit
  tests (valid/wrong-IP/tampered).
- 0-RTT: early keys, 0-RTT packet space, early-data session tickets.
- Huffman known-vector test (RFC 7541 C.3); parser string interning.

## Added in v0.5.0 (implemented + tested)

- HTTP/3 transport: QUIC v1 server (Initial/Handshake/1-RTT packet
  protection, header protection, coalesced packets, ACK generation,
  anti-amplification, transport parameters, version negotiation),
  TLS 1.3 via crypto/tls QUIC API, stream reassembly, H3
  HEADERS/DATA/SETTINGS, QPACK static + Huffman decode/encode,
  same-handler dispatch with `c.Protocol() == "http3"`.
- End-to-end UDP loopback test with an in-repo QUIC client
  (handshake + GET / + QPACK response decode). External interop
  (Chrome/quic-go) not yet validated in this sandbox: its UDP
  sendmsg path is blocked here (EPERM), so interop remains to be
  confirmed on a normal host.
- Per-client connected UDP sockets (SO_REUSEPORT) for replies.

## Added in v0.4.0 (implemented + tested)

- QUIC foundations: varints, long headers, Initial secrets/keys
  (RFC 9001 A.1 vectors pass), AEAD seal/open, HP mask, frame codec,
  HTTP/3 frames, QPACK static encode/decode (indexed/literal).
- io_uring ring setup + NOP probe (EPERM in sandboxed kernels is
  reported, not hidden); `vayu doctor` CLI + gen-dispatch codegen.
- ACME CertManager auto-renewal loop with hot cert swap.
- WebSocket over HTTP/2 Extended CONNECT code path.
- Editor connect-mode edge drawing + delete; Ctx pooling perf work.

## Added in v0.3.0 (implemented + tested)

- Epoll reactor engine (Linux, opt-in): accept4 + epoll multiplexing,
  per-cell reactors, keep-alive/pipelining leftovers, chunked bodies,
  WS/SSE via worker dispatch. Inline-handler mode available.
- Durable step journal + ResumeWorkflow (skips completed nodes).
- ACME http-01 client (account/order/challenge/finalize/download);
  JWS + thumbprint + challenge serving unit-tested, live CA untested.
- Editor drag/add/save; template fragment cache with invalidation.

## Added in v0.2.0 (implemented + tested)

- SO_REUSEPORT cell acceptors (`Config.Cells`), fast Map JSON encoder,
  cached Date header, lazy Ctx allocation, SendFile sendfile streaming.
- Cron/interval/event/queue triggers (Go API + JSON workflow activation).
- Durable execution journal (JSONL WAL) + incomplete-execution detection.
- AES-256-GCM credential store; api.httpCall credential injection.
- Visual workflow editor at `/admin/ui` (SVG graph, executions, palette).
- gRPC framing helpers. Full-server benchmarks vs Fiber/Gin/stdlib
  published in docs/BENCHMARKS.md.

## Remaining (validation, not code)

1. External HTTP/3 interop (Chrome/curl/quic-go) on a non-sandboxed
   host, incl. Retry/0-RTT/migration/datagrams/key-update/QPACK dynamic.
2. io_uring + kqueue + IOCP reactor runtime validation on real
   Linux/macOS/Windows hosts (all compile-verified; epoll fallback
   verified for io_uring).
3. ACME live issuance with a public domain (staging first).
4. Dedicated-hardware benchmark with external load generator;
   epoll hot-path throughput still behind goroutine engine here.
5. Long soak / memory-leak run.

## Known limitations of this build

- Static file serving reads files into memory; SendFile streams.
- Listen blocks until Shutdown from another goroutine (signal wiring
  shown in examples/production).
- Benchmark parity with Fiber is one JSON micro-workload on a shared
  VM; no universal "fastest" claim.

## v7.1.0 Exchange Kernel

- P0 wiring: middleware-order, plugin-compat and capability
  validation run at startup; extensions start/stop with the app;
  registries freeze while serving.
- P1: canonical Exchange/Principal/capabilities in `kernel/`;
  MQTT and CoAP dispatch into the app pipeline; per-route
  streaming; canonical error mapping; CBOR codec.
- P2: `codecs/` and `stores/` extracted; Ctx composed of
  sub-interfaces; adaptive reactor promotion; lite build strips
  HTTP/3/MQTT/CoAP for real. See docs/ARCHITECTURE.md section 19
  for what is still not claimed.
