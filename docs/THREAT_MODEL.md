# Threat model and resource limits

Scope: the Vayu server process facing untrusted networks. Standard library
only, so there is no third-party code in the trust boundary.

## Assets
Availability of the process, confidentiality of other clients' data (pooled
buffers, shared state), integrity of authn/z decisions.

## Limits per protocol

All limits marked (H) are off by default and enabled together by
`Config{Hardened: true}`, or individually by setting the field.

| Surface | Limit | Where |
|---|---|---|
| HTTP/1.1 head (H) | `ReadHeaderTimeout` 10s, header/body size limits, 408 on timeout | `Config` |
| HTTP/1.1 framing | conflicting CL / CL+TE rejected; chunk CRLF strict; trailers capped at 64, forbidden fields dropped | `server.go` |
| HTTP/2 (H flood budgets) | max concurrent streams, header list size, CONTINUATION limit, control-frame budget (1000/s), RST_STREAM budget (200/s) -> GOAWAY | `Config.HTTP2*` |
| HTTP/3 / QUIC | 3x anti-amplification before validation, QPACK varints bounded, stream reassembly caps, idle reaping | `quic.go`, `http3.go` |
| WebSocket | `WebSocketMaxMessageBytes` (16 MiB), masked client frames required, `UpgradeTimeout` | `websocket.go` |
| WebTransport | 64 server-opened streams/conn, 32 unaccepted streams/session, 1 MiB unread per stream | `webtransport_streams.go` |
| MQTT | `MaxPacketBytes` 1 MiB, `MaxClients` 1024, bounded sessions/subscriptions, topic ACLs (`Broker.ACL`/`TopicPatternACL`), authenticated-principal provenance | `protocols/mqtt` |
| CoAP | 64 KiB datagram buffer, fuzzed parser | `protocols/coap` |
| DTLS | stateless cookie before any per-peer state, `MaxPeers`, `PeerIdleTimeout`, handshake reassembly bounded | `protocols/dtls` |
| TCP connections (H) | `MaxConns` 100000 (negative = unlimited), optional `MaxConnsPerIP`, all transports (goroutine, epoll, kqueue, io_uring, IOCP); excess gets 503 | `conn_limits.go` |
| Request body (H) | per-32 KiB deadline = 5s + chunk at `MinBodyRate` (default 1 KiB/s): trickled bodies get 408, slow steady uploads pass | `server.go` |
| TLS | `StartTLS` TLS 1.3-only, PQ-hybrid inherited (CurvePreferences nil) + negotiation telemetry; TLS 1.2 only on named `LegacyTLSListener`; ECH supported | `server.go`, `transport_profile.go` |
| WebSocket origin (H) | cross-origin upgrades rejected (403) unless in `WebSocketAllowedOrigins` | `websocket.go` |
| QUIC state (H caps; Initial size and migration checks always on) | Initials < 1200 bytes dropped, `QUICMaxConns` 10000, automatic Retry at half full, 4096 concurrent datagram handlers, migration only after an authenticated new packet | `http3.go` |
| HTTP/3 0-RTT | per-route `Route.ReplaySafe()` only, never with Authorization; everything else 425 | `http3_early.go`, `transport_profile.go` |
| HTTP/2 resets | client RST_STREAM and server-sent RST_STREAM (MadeYouReset) budgets | `http2.go` |
| Admin surfaces | `MountStats`, `/_vayu/*`, `/admin` loopback only; `...WithAuth` variants for remote | `ops.go`, `compliance.go` |
| Observability | route labels are matched patterns only; log paths stripped of control characters | `observability.go`, `mw/logger` |
| Static files | dotfiles denied, path cleaned, single Range only | `fileserve.go` |

## Known attacker-relevant behaviors

- **Request strings alias pooled buffers.** Anything stored beyond the
  request (map keys, caches) must be `strings.Clone`d. Audited: pinned data,
  dedup, replayguard, coalesce, ratelimit, slidingwindow, tenantlimit. New
  stores must follow the same rule; `-race` tests alone will not catch it.
- **Timeout middleware** closes the connection after 504 so an abandoned
  handler cannot read recycled buffers.
- **CORS**: wildcard origin with credentials panics at startup.
- **Loopback guards and reverse proxies:** the loopback check sees the TCP
  peer. Behind a proxy on the same host every client looks local, so use the
  `...WithAuth` variants there.
- **`MaxConnsPerIP` behind a proxy** counts the proxy as one client; leave it
  off unless connections arrive directly (or via PROXY protocol).
- **QUIC 1-RTT packet numbers** are not deduplicated beyond stream-level
  idempotence; replayed datagrams cannot migrate a connection but may be
  re-processed by stream reassembly.
- **TLS session tickets** use Go's automatic key rotation, per process; a
  multi-instance deployment without shared ticket keys just does full
  handshakes across instances.
- **ipfilter** panics at startup on malformed entries rather than failing open.

## Not defended / out of scope

- Volumetric DDoS (use upstream filtering).
- DTLS has no retransmission: a lossy path can fail handshakes (availability only).
- Browser interop of HTTP/3 and WebTransport is unverified.
- No sandboxing of handler code or WASM beyond the `wasm_security` policies.

## Verification
`go test -race ./...`, fuzz targets (`fuzz_test.go`, `protocols/*/fuzz_test.go`)
run 2 min each in CI; run longer locally before releases.

## Kavach additions (v7.3.0)

Authority is capability-scoped (`Require`/`Cap`), egress goes through
one resolve-validate-pin-dial plane (SSRF/rebinding, credential
origin-binding), workflows are signed + grant-scoped with redacted
traces and an encrypted journal option, MCP tools are allowlisted with
caller identity, and security events anchor in a signed Merkle ledger.
Residual risks are listed in docs/STATUS.md (no independent audit;
in-process code is trusted unless compartmented; revocation is
epoch/TTL; several privacy/IoT wire formats are labelled subsets).
