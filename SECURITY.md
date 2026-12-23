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
`Config{Hardened: true}`. Run internet-facing deployments Hardened. Always on:
stats/admin/introspection endpoints answer loopback only unless mounted with
an auth middleware; 0-RTT HTTP/3 requests with unsafe methods get 425.

## Not yet done

No independent security audit or penetration test has been performed. Treat
this software accordingly and run your own review before exposing it to
hostile networks.
