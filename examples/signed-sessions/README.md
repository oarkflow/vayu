# Example: signed-sessions

Two v7.2.0 hardening features:

- `httpsignature` with `RequireTimestamp`, `RequireNonce` and
  `RequireBodyDigest`: replayed nonces, tampered bodies and stale timestamps
  are rejected (the legacy method+path signature is replayable).
- Sessions with an absolute `TTL`: `Rolling` extends idle time but never past
  creation + TTL, and expired session ids are deleted.

## Run
```bash
cd examples/signed-sessions
go run .            # server on :8088
go run . -client    # signed-request client against the running server
```

## Test (curl)
```bash
./test.sh
```
