# Enterprise Complete Example

Full production-ready Vayu application wiring auth, RBAC, security middlewares, observability, webhooks, and graceful shutdown.

## Features Demonstrated
- **Auth & Identity**:
  - `POST /auth/login`: Typed handler + `Validatable` + brute-force `Lockout` (`429`) + `SignJWT`
  - `POST /auth/logout`: `JWTAuth` + `TokenBlacklist` revocation (`401` after logout)
  - `GET /internal/status`: `APIKeyAuth`
  - `/.well-known/openid-configuration` & `/.well-known/security.txt`
- **Multi-Tenant RBAC, Policy & Resilience**:
  - `Tenant` (`X-Tenant-ID`), `RequirePermission` (`RBAC`), `Policy`, `RequestHash`, `RequestDedup`, `Conditional` (`ETag` `304`), `SlidingWindowLimit`, `LoadShed`, `Timeout`, `IPReputation`, `EarlyData`, `FetchMetadata`, `CORS`, `SecurityHeaders`, `Decompress`, `Compress`.
- **Observability, Errors & Lifecycle**:
  - Flat `stdout` logs with `time.DateTime`, `dur` (`us`/`ms`/`s`), and W3C `traceparent` correlation
  - `EnvProduction` `ErrorOptions` with `RedactSecrets` & RFC 9457 `application/problem+json`
  - `OnStartup` / `OnShutdown` hooks + `WebhookDispatcher.AttachToApp(app)` + graceful `Shutdown(ctx)`
  - `/healthz`, `/metrics`, `/openapi.json`, `/debug/pprof/`

## Run

```bash
go run ./examples/enterprise
```

## Test

```bash
go test -v -race ./examples/enterprise/...
```
