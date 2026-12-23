# Operations

## Zero-downtime upgrade (Unix, goroutine transport)

Send `SIGUSR2` to the running process (or call `App.Upgrade()`). The process
re-execs the new binary on disk, passing the listener as fd 3 and a readiness
pipe as fd 4 (`VAYU_UPGRADE_FD`, `VAYU_UPGRADE_READY_FD`). Once the child is
serving, the parent stops accepting, drains in-flight requests, and exits.
`Connection: close` is sent on keep-alive connections while draining.

Not supported: reactor/cells transports, Windows (`ErrUpgradeUnsupported`).

systemd: the main PID changes on upgrade. Use a PID file and
`Type=forking`-style tracking, or run under a supervisor that tracks the
cgroup:

```ini
[Service]
Type=simple
# do not kill the new process when the old one exits
KillMode=process
ExecReload=/bin/kill -USR2 $MAINPID
```

Verify on staging with your supervisor before relying on it.

## Metrics and health

- `app.MountMetrics("/metrics")`: request totals, `vayu_in_flight_requests`,
  `vayu_draining`, `vayu_protocol_events_total{event=...}`.
- `app.MountHealth()`: `/healthz`, `/readyz` (503 while draining).

## Release

`go run ./cmd/vayu-release -version vX.Y.Z -out dist` builds trimpath binaries,
`SHA256SUMS`, a CycloneDX SBOM, and signs the sums if `VAYU_RELEASE_KEY` is set.
`-genkey` creates a key pair; `-verify dist -pub <hex>` checks signature and hashes.

## Validation on real hosts

`scripts/validate/` has scripts for checks that cannot run in CI sandboxes:
HTTP/3 interop (curl), reactor load (Linux/macOS/Windows), ACME staging, soak.
