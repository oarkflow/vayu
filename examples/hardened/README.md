# Example: hardened

Lean default profile vs. the opt-in hardened profile (`Config{Hardened: true}`):
every defensive network limit (read-header timeout, connection caps,
HTTP/2 flood budgets, QUIC caps, WebSocket origin check, default-deny
auth) is off by default and switched on together, or one at a time.
Metrics are opt-in too: `-metrics` mounts `/metrics`.

## Run
```bash
go run ./examples/hardened                  # lean, no defensive limits
go run ./examples/hardened -hardened        # all network limits on
go run ./examples/hardened -hardened -no-conn-cap
go run ./examples/hardened -metrics         # also expose /metrics
```

Serves `GET /` → `{"hardened":true|false}` on `:8090`.

## Test (curl)
```bash
./examples/hardened/test.sh
```
