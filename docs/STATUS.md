# Vayu v7.3.4 — Implementation Status

> v7.3.0 "Kavach" implements the capability-closed security design
> (caps, compartments, labels, seal, ledger, proof transport) on top of
> v7.2.2 merged with the 2026-12-31 upload (`mw/` rename,
> `app_runtime.go` timeout-clone, gap-fixes/signed-sessions/webhooks
> examples). Requires Go 1.27+ (crypto/hpke, ML-KEM); core is still
> standard-library only. Lean path invariant: routes declaring no
> Kavach features run the previous path (alloc benchmarks unchanged,
> see docs/BENCHMARKS.md).

## Kavach: implemented + tested

- **P0 fail-closed**: Hardened refuses start without `mw` hardener,
  strong AuthSecret (or named `HardenedNoAuth`), or plain-HTTP
  acknowledgement; `SecurityReport()`; late `Use()` error under
  Hardened; secure cookies; harden MaxBody; internal surfaces
  loopback-or-auth (metrics/prometheus/pprof/manifest/OpenAPI/Swagger
  self-contained, no CDN/GraphQL); static/upload containment parity +
  upload auth/quota/expiry; H3 TLS state; strict config decoding;
  release refuses unsigned; non-root Dockerfile; systemd sandbox.
- **P0 auth**: PBKDF2 malformed-hash rejection, TOTP one-time +
  rate-limit, JWT exp/iss/aud/sub/kid rotation + >=32B HS256 secret,
  session bounded locks + Secure/__Host- + signed-mandatory under
  Hardened, tenant only from authenticated binding, nil policy denies,
  signed device auth, OIDC fictional discovery removed + real ID-token
  JWKS verification, API-key expiry/scopes/rotation, WasmClientAuth
  retired to cooperative-client obfuscation (HKDF/HMAC/AES-GCM v2).
- **Egress/workflow/MCP**: one resolve-validate-pin-dial egress plane
  for client/raw/webhooks/pollers/RSS/AI/ACME/proxy/OIDC/SMTP/OTLP/
  OCSP; cluster signed hop proof + credential strip; signed,
  grant-scoped workflows (fs/SQL/egress/credential), redacted traces,
  encrypted journal option; MCP allowlist + identity + cap check;
  MQTT topic ACLs + authenticated provenance.
- **P1 caps**: HMAC macaroon + Ed25519 caveat chains, closed typed
  caveats, monotonic attenuation (property-tested, fuzzed parser),
  `Require`/`ExchangeIdentity`, `c.Cap`/`Attenuate`/`c.Fetch`, epoch
  revocation, canary caps, manifest export/diff/BCL + cmd/vayu-manifest.
- **P2 proof/transport**: TLS 1.3-only profile + named legacy listener,
  PQ negotiation telemetry/RequirePQ, ECH generate/rotate/DNS helper
  (real ECH handshake tested), ACME ECDSA + OCSP stapler/verify,
  exporter channel binding, RFC 9421/9530 sign/verify (Ed25519/ES256),
  sharded fail-closed replay cache, DPoP, asymmetric JWT/JWKS, SPIFFE
  SVID mTLS, per-route 0-RTT policy, signed responses/webhooks.
- **P3 seal/labels**: Keyring interface + local dev keyring (loud
  warning), envelope/field sealing AES-256-GCM with AAD, SealedStore,
  blind indexes (leakage documented), per-subject crypto-shredding
  (shred-then-restore gate tested), label sink checks, cap-gated
  declassification, zeroing secure-buffer pool. ChaCha20-Poly1305 alg
  byte reserved, not wired (in-tree chacha is !vayu_lite).
- **P4 compartments**: WASM host-cap ABI (ungranted imports rejected
  at load, per-tenant pools, zeroed memory, fuel), process workers
  with Landlock/seccomp/namespaces/rlimits enforced on Linux
  (cgroup limits reported unavailable when not delegated — start
  fails unless degraded mode opted in), self-sandbox audit/enforce,
  admin mTLS+cap listener, signed config reload anti-rollback.
- **P5 ledger/privacy/IoT**: signed Merkle transparency log with
  inclusion/consistency proofs, witness cosigning + fork detection,
  trust-root publication; DBSC subset; passkey attestation
  (none/packed-ES256/fido-u2f); Privacy Pass RSABSSA-SHA384-PSS;
  OHTTP with HPKE; DTLS ECDHE-PSK + peer identity; CoAP dedup/rate
  limit.

## Interface-only / labelled subsets / blocked

- KMS/HSM/threshold keyring, TEE attestation-bound key release:
  interfaces + hooks only, unproven without hardware/provider.
- EDHOC: interface + `ErrEDHOCBlocked`. OSCORE: AES-GCM context,
  **not** RFC 8613 (stdlib lacks AES-CCM). DTLS 1.3 not implemented.
- Privacy Pass envelope is not RFC 9578 wire; OHTTP inner encoding is
  not RFC 9292 Binary HTTP; DBSC is a simplified JSON subset. Each is
  labelled in code; no RFC wire-interop claim.
- RFC 9421: self-consistency + tamper tests, no Appendix B vector;
  cross-implementation interop unproven. Live ACME/OCSP/DNS
  publication unproven (machinery + local fixtures tested).
- E2EE sealed mode, ML-DSA proof algorithm, cluster-shared cap
  registries (uses/denylist/epochs are per-process): not implemented.
- Workflow action SHA pinning / image digest pinning: open (offline).
- No independent security audit or penetration test.

---


> v7.2.2 fixes every item from a deep audit of the v7.2.1 ZIP
> (v7.2.1 itself was a packaging correction of v7.2.0's duplicate
> trees). See "What's new in v7.2.2" in the README for the full list.
> Headlines: `vayu new` refuses to overwrite existing files and its
> scaffold builds via a `replace` directive to a local checkout (no
> invalid `v7.x` require; the `/v7` module-path decision is still
> open); `h3-interop.sh` never overwrites/deletes existing certs;
> root `go.mod` declares Go 1.24 with nested modules at their real
> dependency minimums (1.26.2-1.27.4); `gen-dispatch` output compiles
> against the `vayu.Ctx` interface; CLI help/version exit 0; bare
> `vayu-release` creates nothing; `deploy/` is consistent (Go 1.24
> builder, mounted certs, 8443 TCP+UDP, env honored). Regression tests
> cover the CLI, scaffold and codegen fixes.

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

## v7.2.0 Exchange Kernel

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
