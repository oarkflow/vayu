# Security policy

## Reporting a vulnerability

Please report privately; do not open a public issue. Send details (affected
version, reproduction, impact) to the maintainers through the repository's
private security advisory feature. Expect an acknowledgement within 3 business
days and a fix or mitigation plan within 30 days for confirmed issues.

## Supported versions

The latest tagged release receives security fixes.

## Release integrity

Releases ship `SHA256SUMS`, `SHA256SUMS.sig` (ed25519) and a CycloneDX SBOM.
Verify with `go run ./cmd/vayu-release -verify <dir> -pub <hex public key>`.
Release builds are reproducible (`-trimpath`, no build ID, no VCS stamping);
CI rebuilds twice and compares hashes.

Key handling: the signing key lives only in the release CI secret
`VAYU_RELEASE_ED25519_KEY`. Rotate it yearly or on any suspected exposure:
generate a pair with `-genkey`, replace the secret, publish the new public key
in the release notes of the next tag, and keep the old public key listed as
revoked from that tag on.

## Hardening defaults worth knowing

See `docs/THREAT_MODEL.md`. The network limits (connection caps, header and
body deadlines, HTTP/2 flood budgets, QUIC state caps, WebSocket origin check)
are **off by default for speed** and switched on together with
`Config{Hardened: true}`. Run internet-facing deployments Hardened.

Hardened is **fail-closed** (Kavach P0): the app refuses to start when
Hardened is set without the `mw` package imported (no hardener
registered), without an `AuthSecret` of at least 32 bytes (unless the
explicit `HardenedNoAuth` opt-out is set, which logs a loud warning),
when plain HTTP is served without `AllowPlainHTTP` acknowledgement,
or when `Use()` was called after routes were registered. The startup
banner prints `App.SecurityReport()` unless `DisableStartupMessage`.

Always on: internal surfaces (metrics/Prometheus, pprof, manifest,
OpenAPI/Swagger docs, GraphQL, stats/admin/introspection) answer
loopback only unless mounted with `InternalAuth(...)` or the explicit
`InternalAllowRemote(true)`; 0-RTT HTTP/3 requests with unsafe methods
get 425. Config decoding is strict: unknown/misspelled JSON keys and
unknown `VAYU_*` env keys fail load (opt-outs documented in code).
`vayu-release -build` refuses to produce an unsigned release without
`-allow-unsigned`.

## Not yet done

No independent security audit or penetration test has been performed. Treat
this software accordingly and run your own review before exposing it to
hostile networks.

## Kavach (v7.3.0) notes

- Breaking, by design: Hardened without `mw`/strong secret/plain-HTTP
  acknowledgement refuses start; HS256 JWT secrets <32 bytes and
  exp-less tokens are rejected; tenant identity is taken only from
  authenticated claims (X-Tenant-ID ignored unless explicitly opted
  in); internal surfaces (incl. GraphQL) are loopback-only by default;
  webhooks/egress deny private addresses by default (loopback
  receivers need `EgressPolicy{AllowPrivate: true}`); `StartTLS` is
  TLS 1.3-only (TLS 1.2 only via the named `LegacyTLSListener`);
  compliance profiles are self-declared targets, not certifications.
- `WasmClientAuth` is deprecated cooperative-client obfuscation, not
  attestation. Use passkeys/DBSC/DPoP/mTLS/caps for identity.
- No independent audit or penetration test has been performed. Labels
  stop accidental flow, not malicious in-process code (use WASM/process
  compartments). Cap revocation is epoch/TTL-based, not instant
  per-token. Privacy Pass/OHTTP/DBSC/OSCORE wire formats are labelled
  subsets where they differ from the RFCs — see docs/STATUS.md.
