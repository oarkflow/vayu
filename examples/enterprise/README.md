# Enterprise Complete Example

Full production-ready Vayu application wiring auth, RBAC, security middlewares, observability, webhooks, and graceful shutdown.

## Features Demonstrated
- **Auth & Identity**:
  - `POST /auth/login`: Typed handler + `Validatable` + brute-force `Lockout` (`429`) + `SignJWT`
  - `POST /auth/logout`: `JWTAuth` + `TokenBlacklist` revocation (`401` after logout)
  - `GET /internal/status`: `APIKeyAuth`
  - `/.well-known/openid-configuration` & `/.well-known/security.txt`
- **Multi-Tenant RBAC, Policy & Resilience**:
  - `Tenant` (authenticated JWT claim; header ignored), `RequirePermission` (`RBAC`), `Policy`, `RequestHash`, `RequestDedup`, `Conditional` (`ETag` `304`), `SlidingWindowLimit`, `LoadShed`, `Timeout`, `IPReputation`, `EarlyData`, `FetchMetadata`, `CORS`, `SecurityHeaders`, `Decompress`, `Compress`.
- **Observability, Errors & Lifecycle**:
  - Flat `stdout` logs with `time.DateTime`, `dur` (`us`/`ms`/`s`), and W3C `traceparent` correlation
  - `EnvProduction` `ErrorOptions` with `RedactSecrets` & RFC 9457 `application/problem+json`
  - `OnStartup` / `OnShutdown` hooks + `WebhookDispatcher.AttachToApp(app)` + graceful `Shutdown(ctx)`
  - `/healthz`, `/metrics`, `/openapi.json`, `/debug/pprof/`

## Run

This example is a nested Go module (it depends on `oarkflow/authz` and
`oarkflow/template`), so run it from its own directory — `go run
./examples/enterprise` from the repository root does not work. Its
dependencies require **Go 1.26.3+** (the root module needs only 1.24+).

```bash
cd examples/enterprise
go run .
```

## Test

```bash
cd examples/enterprise
go test -v -race ./...
./test.sh   # smoke checks against the running server on :8080
```
