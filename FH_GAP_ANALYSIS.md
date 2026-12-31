# fh → vayu: gap analysis and migration reference

Date: 2026-12-23. Compared: `~/Sites/fh` (`github.com/oarkflow/fh`, last commit acc2f2f) and `~/Sites/vayu` (`github.com/oarkflow/vayu`, b3ceb46).

## Contents

1. Verdict and summary
2. Security and stability defects to fix first
3. Behaviour differences
4. API model differences and translation guide
5. Configuration
6. Features and subsystems
7. Middleware
8. Your projects
9. Migration plan
10. Method and limits
- Appendix A: method-by-method comparison
- Appendix B: top-level names absent from vayu

## How to read the evidence labels

- **[probe]**: reproduced by running code against both checkouts, or vayu where stated.
- **[types]**: from type-checking both modules.
- **[source]**: from reading the code, not executed.
- **[name]**: matched by name or by a text search only. Treat as a lead, not a fact.

## 1. Verdict and summary

**vayu cannot replace fh as a drop-in today.** It does not compile as a substitute, it has defects that make it unsafe to expose with default settings, several same-named features do something different, and some fh subsystems are absent.

Most of what fh does has some counterpart in vayu, often under another name. The work is mainly rewriting call sites, not writing missing features. Counts below are by function, not by exact name:

| Methods | fh total | Same name | Equivalent | Partial | None |
|---|--:|--:|--:|--:|--:|
| Ctx | 148 | 40 | 62 | 19 | 27 |
| App | 109 | 28 | 45 | 29 | 7 |
| Group | 33 | 8 | 9 | 13 | 3 |

Other top-level names not found under the same name (1377): 170 equivalent, 251 partial, 171 covered by the Go standard library, 785 with no counterpart (many are header and MIME constants).

"Same name" includes changed signatures. Counterparts were matched by reading the API and were mostly not executed. Security defects are in section 2.

## 2. Security and stability defects to fix first

These are vayu defects regardless of any migration. The list is what this review found; it was not a full security audit.

### 2.1 Response header injection (critical) [probe]

vayu writes CR/LF from header values straight to the wire. With the value `a\r\nX-Injected: yes`, each of these produced a separate `X-Injected: yes` header line:

- `c.Set("X-V", value)`
- `c.SetCookie("n", value, 0)`
- `c.Redirect("/x" + value)`

`c.SetCookie` also does not escape `;`, so the value `a; Domain=evil.test` added a `Domain` attribute. Any handler that puts request data into a header, cookie or redirect is exposed. fh, given the same inputs, omitted the offending header. Tested over HTTP/1.1 only.

**Fix:** reject or drop CR, LF and NUL in every header name and value at the single point where headers are written, for HTTP/1.1, HTTP/2 and HTTP/3; validate cookie names, values and attributes.

### 2.2 A handler panic kills the process (critical) [probe]

On a default app over HTTP/1.1, a panic in a handler exits the server. `runHandler` (`vayu.go:531`) recovers only when an `OnPanic` hook is registered. HTTP/2 has its own `recover` (`http2.go:1154`) [source]. fh returns 500.

**Fix:** always recover in dispatch; let an explicit option turn it off.

### 2.3 `Recover` does not protect handlers under `Timeout` (critical) [probe]

`app.Use(middlewares.Recover(), middlewares.Timeout(time.Second))` with a panicking handler still crashes the process. `Timeout` runs the handler in a new goroutine (`middlewares/timeout/timeout.go:117`) with no `recover`, and a `recover` in another goroutine cannot catch it.

**Fix:** recover inside that goroutine and pass the panic back to the caller.

### 2.4 Client IP can be spoofed [probe]

`c.IP("10.0.0.1")` returned a forged `X-Forwarded-For` value although the peer was not that proxy. `request_core.go:507` ignores the argument's content: any argument means "trust the leftmost XFF entry".

**Fix:** check that the peer is in the trusted list, then walk XFF from the right.

### 2.5 Route constraints accept invalid values [probe]

| Constraint | Input `zz!!` |
|---|---|
| `<int>`, `<uuid>`, `<alpha>` | rejected (404) |
| `<uint>` | **accepted** |
| `<[0-9]+>` (bare regex, valid in fh) | **accepted** |

vayu needs the form `<regex:...>`; unknown constraints are ignored. `<uuid>` only checks length and dash positions [source]. Ported routes can silently lose validation.

**Fix:** support fh's constraint names and bare regex, and panic at registration on an unknown constraint.

### 2.6 Other risks [source unless marked]

| Item | Detail |
|---|---|
| Request ID trusted by default | vayu accepted a 4000-character client `X-Request-Id` and echoed it [probe]. fh ignores incoming IDs unless `TrustIncoming` is set |
| Rate limiter memory | `middlewares/ratelimit` never removes entries from its bucket map |
| Session absolute lifetime | `sessionPayload.Created` (`store.go:177`) is never set, and each save renews the TTL, so the documented absolute TTL is not enforced |
| Session concurrency | No per-session lock; parallel requests can overwrite each other. fh serializes them |
| `httpsignature` | Signs only `METHOD path` with HMAC: no body, timestamp or nonce, so it can be replayed |
| `basicauth` | Takes plaintext passwords in a map; fh supports password hashes |
| Server header | `Server: Vayu` is sent by default [probe] |

## 3. Behaviour differences

| Behaviour | fh | vayu | Evidence |
|---|---|---|---|
| `/opt/:id?` | `/opt` and `/opt/3` match | `/opt` 404; `/opt/3` matches with empty `id` | probe |
| Global middleware on 404 | runs | **skipped** | probe |
| Global middleware on 405 | runs | **skipped** | probe |
| Global middleware on plain `OPTIONS` | runs | **skipped** (CORS preflights do run) | probe + source |
| `Use` after a route is registered | does not apply to it | does not apply to it | probe |
| Default security headers | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy` sent | none sent | probe |
| `Date` header | off by default | sent | probe |
| Error body | RFC 9457 style (`type`, `title`, `detail`, `code`, `kind`, ...) | `{"code","error","status"}` | probe |
| Error code strings | `NOT_FOUND`, `PANIC`, ... | `http_404`, `http_418`, ... | probe |
| Returned plain error | generic 500 | generic 500 | probe |
| `:id`, `*path`, trailing slash, case-sensitive paths, `HEAD` on a `GET` route | match | match | probe |
| Outbound client to private addresses | not compared | blocked unless `AllowPrivate` | source |

Consequences: access logs, metrics, security headers and rate limits installed with `Use` will not cover unknown paths, so path scanning goes unlogged and unthrottled. Front-end code that parses error bodies will need changes.

## 4. API model differences and translation guide

### 4.1 Middleware [types]

```go
// fh
func Auth(c fh.Ctx) error {
    if c.Get("Authorization") == "" {
        return c.SendStatus(401)
    }
    return c.Next()
}

// vayu
func Auth(next vayu.Handler) vayu.Handler {
    return func(c vayu.Ctx) error {
        if c.Get("Authorization") == "" {
            return c.Status(401).SendString("Unauthorized")
        }
        return next(c)
    }
}
```

vayu `Ctx` has no `Next`. An adapter needs `Next` support in vayu's context, because middleware typed as `func(vayu.Ctx) error` has no way to reach the next handler.

### 4.2 Routes [types]

```go
app.Get("/x", auth, audit, handler)          // fh: variadic chain, returns *App
app.Get("/x", handler)                       // vayu: one handler, returns *Route
app.Route("GET", "/x").Use(auth, audit).Then(handler) // vayu: per-route middleware
```

### 4.3 Construction [types]

```go
app := fh.New(fh.WithReadTimeout(5*time.Second))       // also NewFast, NewProduction, NewWithConfig
app := vayu.New(vayu.Config{ReadTimeout: 5*time.Second})
```

### 4.4 Common call translations

| fh | vayu | Note |
|---|---|---|
| `c.Param("id")` | `c.Params("id")` | `Param` is missing |
| `c.Get(name, def)`, `c.Query(name, def)` | `c.Get(name)`, `c.Query(name)` | no default argument |
| `c.SendStatus(204)` | `c.NoContent()` or `c.Status(n)` | |
| `c.Send(b)` | `c.SendBytes(b)` | |
| `c.Type("json")` | `c.SetContentType(...)` | |
| `c.Hostname()` | `c.Host()` | |
| `c.OriginalURL()` | `c.Path()` + `c.RawQuery()` | |
| `c.BodyParser(v)` | `c.Bind(v)` | binding rules not compared |
| `c.BodyRaw()`, `c.BodyCopy()` | `c.Body()` plus your own copy | |
| `c.SetCookie(&fh.Cookie{...})` | `c.SetCookieOpts(name, value, opts)` | no `Expires`, `Partitioned`; see 2.1 |
| `c.GetCookie(n)` | `c.Cookie(n)` | |
| `c.Stream(func(w *fh.StreamWriter) error)` | `c.Stream(contentType, reader)` or `c.WriteStream` | push vs pull model |
| `c.SSE()` | `c.StartSSE()`, `c.SSEvent` | no `SSE` controller, `Ping`, `Done`, `SetRetry` |
| `c.Render(name, data, layout)` | `c.Render(name, data)` | layout set through `App.Layout` |
| `fh.NewHTTPError(status, code, msg)` | `vayu.NewError(code, msg)` and set `Status`, or `vayu.Err(status, msg)` | `vayu.AppError` carries `Kind`, `Severity`, `Retryable`, `Meta` like fh |
| `app.GetTyped(...)`, `PostTyped(...)` | `vayu.HandleGet(app, ...)`, `vayu.PostT(app, ...)` | typed request and response |
| `app.Add(method, path, h)` | `app.Method(method, path, h)` | |
| `fh.StatusNotFound` | `http.StatusNotFound` | vayu exports no `Status*` constants |
| `app.Listen(addr)` | `app.Listen(addr)` | same signature |
| `app.Shutdown()`, `ShutdownWithTimeout(d)` | `app.Shutdown(ctx)` | |
| `resp, err := app.Test(req)` | `resp := app.Test(req)` | returns `*vayu.TestResponse`; tests need rewriting |
| `app.Static(prefix, root, cfg)` | `app.Static(prefix, dir)` | no config, no `StaticFS` |

### 4.5 Interfaces

- `TemplateEngine` has the same method signature in both, so engines should carry over [types].
- The `Logger` interfaces differ (`args ...any` vs `fields ...Map`), but `vayu.NewKVLoggerAdapter` accepts any logger with fh's method set, so existing fh loggers can be wrapped [source].

## 5. Configuration

### 5.1 Default limits [probe]

| Setting | fh `New()` | vayu `New()` |
|---|---|---|
| Max request body | 4 MiB | 10 MiB |
| Header size / count | 64 KiB / 64 fields | 64 KiB / count limit not checked |
| Request line | 8 KiB | not checked |
| Read / write / idle timeout | 10s / 30s / 120s | 30s / 30s / 120s |
| Header read timeout | 5s | **off** (10s with `Hardened`) |
| Max connections / per IP | 10000 / 100 | **unlimited** (`Hardened`: 100000 / unlimited) |

Set these explicitly, or `Hardened: true`, when porting. `Hardened` also turns on default-deny auth, so test it per app. It was not probed against the defects in section 2.

### 5.2 fh settings with no matching vayu `Config` field [types + name]

- Timeouts: `HandlerTimeout`, `RequestBodyTimeout` (vayu has `MinBodyRate`), `TLSHandshakeTimeout`, `HTTP2IdleTimeout`, `HTTP3IdleTimeout`, `ShutdownTimeout` (vayu has `ShutdownGrace`).
- Buffers and limits: `ReadBufferSize`, `WriteBufferSize`, `MaxBufferedRequestBytes`, `MaxBufferedResponseBytes`, `MaxHeaderCount`, `MaxRequestLineSize`.
- Protocol: `DisableKeepAlive`, `DisableH2C`, `SendKeepAliveHeader`.
- Security: `SecureByDefault`, `AllowedHosts` (vayu has a `hostguard` middleware), `ContentSecurityPolicy`, `HSTSPreload`, `DeploymentSecurityGate`.
- Hooks and errors: `NotFoundHandler`, `MethodNotAllowed`, `OptionsHandler` (vayu has hooks), `RequestHeadHandler`, `ConnContext`, `BaseContext`, `ErrorOptions`, `Environment`, `Debug`, `Mode`.
- Features: `Compliance`, `Audit`, `Redaction`, `SharedState`, `Reliability`, `Kernel`, `HTTP3` options, `SafeParams`, `CaptureResponseBody`.

`RequestHeadHandler` matters for upload endpoints: it rejects a request before the body is read.

## 6. Features and subsystems

### 6.1 No counterpart found [name]

| fh | What it is | Note |
|---|---|---|
| `mira`, `protocol` | Custom encrypted UDP transport | |
| `delegation`, `durable`, `resume`, `journal`, `gateway`, `browser`, `mobile`, `cmd/mira-*` | Services and clients built on MIRA | vayu's `EnableJournal` is a workflow log, not fh `journal` |
| `pkg/securetransport`, `mw/securetransport`, `wasm/` | Device-bound encrypted request/response and WASM client | vayu has `WasmClientAuth` with `WasmSessionStore` (ECDH sessions, encryption, replay protection): the same goal with a different wire protocol, so fh clients cannot talk to it [source] |
| `pkg/continuity` | Replayable sessions across transports | vayu has `FHXFrame` encoding only [source] |
| `pkg/exchange` | FHX/1 client, server and store | vayu `App.Exchange` / `DispatchExchange` are a different model |
| `kernel/xdp` | XDP packet admission | |
| 103 Early Hints, HTTP/2 push, RFC 9218 priority, `Prefer` | Protocol features | |
| TLS state on the request | Client certificate and TLS details in handlers | `app.StartTLSConfig` can require client certificates, but `Ctx` exposes none, so `mw/mtls` cannot be rebuilt without a vayu change [source] |
| HTTP/3 client | Outbound HTTP/3 | |

Under another name, so **not** missing: typed routes (`HandleGet`, `PostT`), outbox and inbox (`cluster`), durable queue and workers (`DurableQueue`, `Broker`, `Jobs`), idempotency, request budgets, SLO tracking, Merkle audit ledger, PROXY protocol, prefork, health endpoints, OpenAPI and Swagger, problem details, flash messages, config reload.

### 6.2 Present in vayu but shallower or different

| Feature | Difference | Evidence |
|---|---|---|
| Validation | vayu knows `required`, `email`, `min`, `max`, `oneof` and ignores any other rule. fh has 40 named rules (`len`, `gte`, `url`, `uuid`, `alpha`, `ip`, `cidr`, `datetime`, `eqfield`, ...) | source |
| Static files | No `Compress`, `Browse`, index list, custom 404, precompressed or cache settings; fixed `public, max-age=3600`. Dotfiles are refused | source |
| HTTP client | Different config. vayu adds retries, hedging, circuit breaker; no `BaseURL`, TLS config, certificate pinning, proxy or cookie jar fields | source |
| Errors | vayu has `AppError` with kind, severity, retryability, redaction and environment options, plus `BadRequest`, `Conflict` and similar constructors. Type names and signatures differ; some fh constructors (`RateLimited`, `Unavailable`, ...) become `NewError(code, msg)` | source |
| Reliability | vayu has `Idempotency`, `DurableQueue`, `Broker`, and outbox/inbox interfaces in `cluster`. No request journal, pluggable queue storage, leases or transaction API like fh | source |
| Sessions | See 2.6. No `SessionManager`, `LockTimeout` or `kv.Store` backing | source |
| Cookies | No signed-cookie method on a `Cookie` type, no `Expires` or `Partitioned` | types |
| Swagger / OpenAPI | vayu has `MountOpenAPI`, `MountSwaggerUI`; output not compared | name |
| Compliance, audit, Merkle | vayu has `MountCompliance` and an audit ledger; contents not compared | name |
| WebSocket | vayu has `App.WS`, `WSConn`, rooms. fh `pkg/websocket` adds an envelope/subscribe protocol and hub | source + name |
| HTTP/3, ACME, prefork, PROXY protocol | Present in both; behaviour and conformance not compared | name |

## 7. Middleware

Every fh middleware needs rewriting of the call site, even where a namesake exists, because of section 4.1.

### 7.1 Compared in detail (the ones you use most) [source]

| Middleware | fh offers, vayu lacks | Notes |
|---|---|---|
| `logger` | named formats and token format strings, `slog`, multiple writers, async queue with drop policy, line cap, skip by prefix/extension/method/status, query redaction | vayu logs synchronously under a mutex; method, path, status, duration only |
| `cors` | `AllowPrivateNetwork`, `AllowOriginFunc`, `OriginStore` (memory/file with reload), wildcard subdomains | vayu matches origins exactly; lists are comma strings |
| `requestid` | validator, length cap, generator with context, untrusted-by-default | see 2.6 |
| `bodylimit` | limit applied to the request itself (`fh.LimitRequestBody`), so it also covers streamed reads | vayu checks `len(c.Body())` after the body is read |
| `session` | manager, locking, `kv.Store`, `SetSession`/`GetSession`/`DeleteSession` | `app.Sessions(cfg)` |
| `ratelimiter` | pluggable store (shared across replicas), adaptive and load-aware limiters, `X-RateLimit-*` headers | vayu is an in-memory token bucket; fh is a fixed window |
| `security` → `helmet` | CSP nonce, report-only CSP | vayu defaults to `default-src 'self'`, which can break pages that worked with fh |
| `timeout` | cooperative mode, custom handlers, header | vayu runs the handler in a goroutine; see 2.3 |
| `recover` | stack capture and limit, logger, custom panic handler | |
| `skip` | composable predicates | vayu has only a `Skip` func per middleware |
| `static` | listing, ETag options, SPA fallback, download mode | |
| `compress` | custom encoders, BREACH protection | |
| `csrf` | browser binding, key rotation, session binding, origin checks, `RotateToken` | vayu is double-submit and **exempts any request with `Authorization` or `X-API-Key`** |
| `basicauth` | hashed passwords, providers, CSV/JSON storage | |
| `apikey` | hashed keys, records, scopes, revocation through a store, usage hook | vayu has `AuthAPIKey` and a separate `APIKeyStore` |
| `etag` → `conditional` | `Weak`, `MinSize`, `Methods` | `conditional.New()` takes no options |
| `fetchmetadata` | allowed destinations, exempt paths, filter, custom deny | no options in vayu |
| `earlydata` | allowed methods, idempotency-key allowance | no options in vayu |
| `realip` | header list, CIDR values, `TrustAll` | |
| `coalesce` | TTL, entry and size caps, vary headers, cookie safety | |
| `auditlog` | sinks, severity, event types | vayu only calls a callback |
| `httpsignature` | **different feature**: fh signs responses with Ed25519 (RFC 9421) and nonce storage; vayu verifies an HMAC on requests | |

### 7.2 Full inventory [name]

| fh `mw/` | vayu | Status |
|---|---|---|
| `acceptquery` | `acceptquery` | same name; behaviour not compared |
| `actor` | `actor` | same name; behaviour not compared |
| `adaptiveconcurrency` | `adaptiveconcurrency` | same name; behaviour not compared |
| `admin` | core `MountAdmin` (different) | different name; behaviour not compared unless in 7.1 |
| `apikey` | `apikey` | same name; see 7.1 |
| `apiversion` | `apiversion` | same name; behaviour not compared |
| `audit` | core audit ledger | different name; behaviour not compared unless in 7.1 |
| `auditlog` | `auditlog` | same name; see 7.1 |
| `backpressure` | `backpressure` | same name; behaviour not compared |
| `basicauth` | `basicauth` | same name; see 7.1 |
| `bodylimit` | `bodylimit` | same name; see 7.1 |
| `bulkhead` | `bulkhead` | same name; behaviour not compared |
| `cache` | responsecache | different name; behaviour not compared unless in 7.1 |
| `circuitbreaker` | `circuitbreaker` | same name; behaviour not compared |
| `coalesce` | `coalesce` | same name; see 7.1 |
| `compliance` | core `MountCompliance` | different name; behaviour not compared unless in 7.1 |
| `compress` | `compress` | same name; see 7.1 |
| `conditional` | `conditional` | same name; behaviour not compared |
| `contentdigest` | `contentdigest` | same name; behaviour not compared |
| `contract` | `bodylimit` plus a small custom check | partial |
| `correlationid` | `correlationid` | same name; behaviour not compared |
| `cors` | `cors` | same name; see 7.1 |
| `csrf` | `csrf` | same name; see 7.1 |
| `decompress` | `decompress` | same name; behaviour not compared |
| `deviceauth` | `deviceauth` | same name; behaviour not compared |
| `earlydata` | `earlydata` | same name; see 7.1 |
| `etag` | conditional | different name; behaviour not compared unless in 7.1 |
| `favicon` | `favicon` | same name; behaviour not compared |
| `fetchmetadata` | `fetchmetadata` | same name; see 7.1 |
| `hostguard` | `hostguard` | same name; behaviour not compared |
| `httpsignature` | `httpsignature` | same name; see 7.1 |
| `idempotency` | core `vayu.Idempotency` | different name; behaviour not compared unless in 7.1 |
| `ipreputation` | `ipreputation` | same name; behaviour not compared |
| `ipthrottle` | ratelimit (approximate) | different name; behaviour not compared unless in 7.1 |
| `ipwhitelist` | ipfilter | different name; behaviour not compared unless in 7.1 |
| `lifecycle` | `Hooks` (`PreHandler`, `PostHandler`, `OnResponse`) | equivalent |
| `loadshed` | `loadshed` | same name; behaviour not compared |
| `logger` | `logger` | same name; see 7.1 |
| `maintenance` | `maintenance` | same name; behaviour not compared |
| `metrics` | core `App.MetricsMiddleware` | different name; behaviour not compared unless in 7.1 |
| `mtls` | `app.StartTLSConfig` | listener only; handlers cannot read the certificate |
| `override` | methodoverride | different name; behaviour not compared unless in 7.1 |
| `policy` | `policy` | same name; behaviour not compared |
| `pprof` | `pprof` | same name; behaviour not compared |
| `privacy` | `privacy` | same name; behaviour not compared |
| `proxy` | `proxy` | same name; behaviour not compared |
| `ratelimiter` | ratelimit, slidingwindow | different name; behaviour not compared unless in 7.1 |
| `realip` | `realip` | same name; see 7.1 |
| `recover` | `recover` | same name; see 7.1 |
| `redirect` | `redirect` | same name; behaviour not compared |
| `reliability` | `Idempotency`, `DurableQueue` | partial |
| `replay` | replayguard | different name; behaviour not compared unless in 7.1 |
| `requestdedup` | dedup | different name; behaviour not compared unless in 7.1 |
| `requesthash` | `requesthash` | same name; behaviour not compared |
| `requestid` | `requestid` | same name; see 7.1 |
| `retrybudget` | `retrybudget` | same name; behaviour not compared |
| `rewrite` | `rewrite` | same name; behaviour not compared |
| `scheduler` | `concurrencylimit`, `loadshed`, `bulkhead` (approximate) | no priority scheduling |
| `securetransport` | `WasmClientAuth` | different protocol |
| `security` | helmet, harden | different name; behaviour not compared unless in 7.1 |
| `servertiming` | `servertiming` | same name; behaviour not compared |
| `session` | core `App.Sessions` | different name; behaviour not compared unless in 7.1 |
| `signature` | webhook (approximate) | different name; behaviour not compared unless in 7.1 |
| `skip` | per-middleware `Skip` option | equivalent for common cases, no predicate combinators |
| `slidingwindow` | `slidingwindow` | same name; behaviour not compared |
| `slowlog` | `slowlog` | same name; behaviour not compared |
| `slowloris` | `slowloris` | same name; behaviour not compared |
| `smartcache` | responsecache, cachecontrol | different name; behaviour not compared unless in 7.1 |
| `static` | core `App.Static` | different name; behaviour not compared unless in 7.1 |
| `tenant` | `tenant` | same name; behaviour not compared |
| `tenantlimit` | `tenantlimit` | same name; behaviour not compared |
| `timeout` | `timeout` | same name; see 7.1 |
| `timestamp` | replayguard (approximate) | different name; behaviour not compared unless in 7.1 |
| `tracing` | core `Tracing` | different name; behaviour not compared unless in 7.1 |
| `trailingslash` | `redirect.TrailingSlashRedirect` | equivalent |
| `validate` | core `vayu.Validate`, typed handlers | partial (five rules) |
| `webhook` | `webhook` | same name; behaviour not compared |
| `workflow` | core workflows (different model) | different name; behaviour not compared unless in 7.1 |

Only in vayu: `authfunc`, `authz`, `bearer`, `blacklist`, `botguard`, `cachecontrol`, `chaos`, `concurrencylimit`, `dedup`, `harden`, `helmet`, `i18n`, `ipfilter`, `jwtauth`, `lockout`, `metering`, `methodoverride`, `oidc`, `ratelimit`, `rbac`, `replayguard`, `responsecache`, `responsetime`, `secured`, `securitytxt`, `securityutil`, `staticprecompressed`, `totp`.

## 8. Your projects

Text scan of `~/Sites`, excluding `fh`, `vayu`, `.claude` worktrees and vendored code. Counts are approximate. "Ctx funcs" counts function signatures that take `fh.Ctx`; "`Next()`" counts calls in files that use `fh.Ctx`, so it may include unrelated `Next` methods.

| Project | Go files importing fh | of which tests | Ctx funcs | `Next()` | Distinct fh packages | Heaviest files |
|---|--:|--:|--:|--:|--:|---|
| mancha | 105 | 35 | 272 | 37 | 8 | `mancha/appmodel/form_routes.go`, `mancha/appmodel/auth.go`, `mancha/platform/resources_queue.go` |
| ref | 96 | 34 | 137 | 18 | 8 | `ref/platform/resources_queue.go`, `ref/platform/resources_securetransport.go`, `ref/platform/routes.go` |
| dagflow | 72 | 37 | 323 | 23 | 1 | `dagflow/graph_admin.go`, `dagflow/server.go`, `dagflow/page_runtime.go` |
| idsetu | 46 | 5 | 283 | 15 | 25 | `idsetu/internal/httpapi/user.go`, `idsetu/internal/httpapi/staff.go`, `idsetu/internal/httpapi/operations.go` |
| dagflow-examples | 18 | 4 | 22 | 8 | 1 | `dagflow-examples/scenarios/municipality/main.go`, `dagflow-examples/scenarios/medical_multidos/main.go`, `dagflow-examples/scenarios/medical/main.go` |
| flow-state | 18 | 1 | 214 | 11 | 5 | `flow-state/backend/internal/app/handlers.go`, `flow-state/backend/internal/app/linear.go`, `flow-state/backend/internal/app/asana.go` |
| sse | 12 | 2 | 31 | 0 | 4 | `sse/web.go`, `sse/examples/sse-hub/main.go`, `sse/examples/simple-server/main.go` |
| fh-contrib | 12 | 3 | 51 | 11 | 6 | `fh-contrib/mw/authz/authz.go`, `fh-contrib/mw/jwt/jwt.go`, `fh-contrib/mw/tcpguard/tcpguard.go` |
| rtcd | 10 | 2 | 23 | 2 | 2 | `rtcd/server/rest.go`, `rtcd/examples/demo/main.go`, `rtcd/server/ws.go` |
| trust-platform | 9 | 0 | 98 | 8 | 24 | `trust-platform/internal/httpapi/routes.go`, `trust-platform/internal/httpapi/verification_routes.go`, `trust-platform/internal/httpapi/verifier_review.go` |
| broker | 5 | 0 | 7 | 1 | 1 | `broker/examples/internal/fhhttp/adapter.go`, `broker/examples/stage4_websocket/main.go`, `broker/examples/stage2_metrics/main.go` |
| TeraiKitchen | 5 | 0 | 188 | 8 | 12 | `TeraiKitchen/internal/web/api.go`, `TeraiKitchen/internal/web/messages.go`, `TeraiKitchen/internal/web/ordering_schedule.go` |
| authz | 5 | 1 | 22 | 3 | 1 | `authz/examples/fhfabric/fhfabric.go`, `authz/examples/fabric/expenses-api/main.go`, `authz/examples/fhfabric/fhfabric_test.go` |
| lookupx | 3 | 0 | 82 | 2 | 8 | `lookupx/pkg/multi_fh.go`, `lookupx/pkg/http_fh.go`, `lookupx/pkg/fh_http.go` |
| sql | 2 | 0 | 70 | 0 | 5 | `sql/pkg/server/server.go`, `sql/etl/http.go` |
| interpreter | 1 | 0 | 6 | 3 | 13 | `interpreter/plugins/server/server.go` |
| tcpguard | 1 | 0 | 13 | 0 | 1 | `tcpguard/examples/tcpguard_fh_server/main.go` |
| opsplatform | 1 | 0 | 24 | 0 | 2 | `opsplatform/internal/httpapi/server.go` |

### 8.1 fh packages each project imports

- **mancha**: `fh`, `fh/mw/httpsignature`, `fh/mw/securetransport`, `fh/mw/session`, `fh/pkg/httpsignature`, `fh/pkg/securetransport`, `fh/pkg/storage/kv`, `fh/pkg/websocket`
- **ref**: `fh`, `fh/mw/httpsignature`, `fh/mw/securetransport`, `fh/mw/session`, `fh/pkg/httpsignature`, `fh/pkg/securetransport`, `fh/pkg/storage/kv`, `fh/pkg/websocket`
- **dagflow**: `fh`
- **idsetu**: `fh`, `fh-contrib/logger`, `fh-contrib/mw/authz`, `fh-contrib/pkg/storage/kv/redis`, `fh/mw/auditlog`, `fh/mw/bodylimit`, `fh/mw/coalesce`, `fh/mw/contract`, `fh/mw/cors`, `fh/mw/earlydata`, `fh/mw/fetchmetadata`, `fh/mw/httpsignature`, `fh/mw/logger`, `fh/mw/metrics`, `fh/mw/ratelimiter`, `fh/mw/requestid`, `fh/mw/securetransport`, `fh/mw/security`, `fh/mw/session`, `fh/mw/skip`, `fh/mw/timeout`, `fh/pkg/config`, `fh/pkg/httpsignature`, `fh/pkg/securetransport`, `fh/pkg/storage/kv`
- **dagflow-examples**: `fh`
- **flow-state**: `fh`, `fh/mw/cors`, `fh/mw/logger`, `fh/mw/requestid`, `fh/pkg/websocket`
- **sse**: `fh`, `fh/mw/cors`, `fh/mw/logger`, `fh/mw/static`
- **fh-contrib**: `fh`, `fh-contrib/mw/jwt`, `fh/contrib/compress`, `fh/contrib/otel`, `fh/mw/compress`, `fh/pkg/storage/kv`
- **rtcd**: `fh`, `fh/pkg/websocket`
- **trust-platform**: `fh`, `fh-contrib/logger`, `fh-contrib/mw/authz`, `fh/mw/auditlog`, `fh/mw/bodylimit`, `fh/mw/coalesce`, `fh/mw/contract`, `fh/mw/cors`, `fh/mw/earlydata`, `fh/mw/fetchmetadata`, `fh/mw/httpsignature`, `fh/mw/logger`, `fh/mw/metrics`, `fh/mw/ratelimiter`, `fh/mw/requestid`, `fh/mw/securetransport`, `fh/mw/security`, `fh/mw/session`, `fh/mw/skip`, `fh/mw/timeout`, `fh/pkg/config`, `fh/pkg/httpsignature`, `fh/pkg/securetransport`, `fh/pkg/storage/kv`
- **broker**: `fh`
- **TeraiKitchen**: `fh`, `fh/mw/bodylimit`, `fh/mw/csrf`, `fh/mw/logger`, `fh/mw/ratelimiter`, `fh/mw/realip`, `fh/mw/recover`, `fh/mw/requestid`, `fh/mw/security`, `fh/mw/session`, `fh/mw/skip`, `fh/mw/timeout`
- **authz**: `fh`
- **lookupx**: `fh`, `fh/mw/apikey`, `fh/mw/bodylimit`, `fh/mw/compress`, `fh/mw/recover`, `fh/mw/requestid`, `fh/mw/security`, `fh/mw/static`
- **sql**: `fh`, `fh/mw/basicauth`, `fh/mw/cors`, `fh/mw/logger`, `fh/mw/static`
- **interpreter**: `fh`, `fh/mw/basicauth`, `fh/mw/bodylimit`, `fh/mw/compress`, `fh/mw/cors`, `fh/mw/csrf`, `fh/mw/etag`, `fh/mw/logger`, `fh/mw/ratelimiter`, `fh/mw/realip`, `fh/mw/recover`, `fh/mw/requestid`, `fh/mw/timeout`
- **tcpguard**: `fh`
- **opsplatform**: `fh`, `fh/contrib/mw/tcpguard`

### 8.2 What this means per group

- **Depends on subsystems vayu lacks** (secure transport, `pkg/storage/kv`, response signing, `fh-contrib`): check the list above for `securetransport`, `storage/kv`, `httpsignature`. These cannot move until section 6 is closed.
- **Core API, few packages** (for example `tcpguard`, `opsplatform`, `sql`, `dagflow-examples`): the natural pilots once section 2 is fixed.
- **`fh-contrib`** is a shared dependency; port it, or replace each module with a vayu middleware, before its users.

### 8.3 Most used root names (number of projects)

`Ctx` 18, `App` 15, `HandlerFunc` 15, `New` 15, `StatusForbidden` 10, `StatusUnauthorized` 10, `StatusBadRequest` 9, `StatusInternalServerError` 9, `Map` 8, `StatusConflict` 8, `StatusNotFound` 8, `StatusServiceUnavailable` 8, `WithMaxRequestBodySize` 8, `HTTPError` 6, `Option` 6, `SameSiteStrict` 6, `StaticConfig` 6, `Cookie` 5, `SameSiteLax` 5, `StatusCreated` 5, `StreamWriter` 5, `WithStartupBannerDisabled` 5, `Handler` 4, `NewHTTPError` 4, `SSE` 4, `SSEEvent` 4, `StatusAccepted` 4, `StatusBadGateway` 4, `StatusNoContent` 4, `StatusTooManyRequests` 4, `WithErrorHandler` 4, `WithReadHeaderTimeout` 4, `WithTemplateEngine` 4, `Client` 3, `ClientConfig` 3, `Group` 3, `HeaderHostStr` 3, `Logger` 3, `NewClient` 3, `NewFast` 3, `Principal` 3, `SetPrincipal` 3, `StatusGone` 3, `StatusNotImplemented` 3, `StatusSeeOther` 3, `StatusUnprocessableEntity` 3, `WithIdleTimeout` 3, `WithLogger` 3, `WithSecureByDefault` 3, `WithShutdownTimeout` 3, `BadRequest` 2, `DurableQueue` 2, `DurableQueueConfig` 2, `EnvDevelopment` 2, `EnvProduction` 2, `ErrorHandler` 2, `HeaderContentType` 2, `InboxDedupeKey` 2, `InboxMessage` 2, `LimitRequestBody` 2, `ModeDevelopment` 2, `ModeProduction` 2, `MultipartStreamOptions` 2, `MultipartStreamPart` 2, `NewDurableQueue` 2, `NewMemoryOutboxInboxStoreWithLimit` 2, `NewProduction` 2, `OpenDurableQueue` 2, `OutboxMessage` 2, `QueueHandler` 2, `QueueJob` 2, `QueueStats` 2, `QueueStorage` 2, `ResponseConn` 2, `StatusMethodNotAllowed` 2, `StatusMisdirectedRequest` 2, `StatusOK` 2, `StatusPayloadTooLarge` 2, `StatusUpgradeRequired` 2, `StreamMultipart` 2, `WithAllowedHosts` 2, `WithDisableHTTP2` 2, `WithDisablePanicRecovery` 2, `WithEnvironment` 2, `WithHandlerTimeout` 2, `WithMaxBufferedRequestBytes` 2, `WithMaxConnectionsPerIP` 2, `WithMaxHeaderCount` 2, `WithMaxHeaderListSize` 2, `WithMaxInFlightRequests` 2, `WithMode` 2, `WithRequestBodyTimeout` 2, `WithSendDateHeader` 2, `WithStreamRequestBody` 2, `Config` 1, `ErrBodyTooLarge` 1, `ErrorOptions` 1, `Extractor` 1, `HandlerFuncs` 1, `HeaderContentTypeStr` 1, `MIMETextHTMLCharsetUTF8` 1, `MethodPOST` 1, `MultipartFile` 1, `NewDefaultLogger` 1, `NewNoopLogger` 1, `NewWithConfig` 1, `NoRetry` 1, `PrincipalFrom` 1, `RedirectPolicy` 1, `RequestBodyLimitError` 1, `RequestTLSState` 1, `RequireRole` 1, `SameSite` 1, `Static` 1, `StatusFound` 1, `StatusNotModified` 1, `StatusUnsupportedMediaType` 1, `UnsupportedMediaType` 1, `WithErrorOptions` 1, `WithMethodNotAllowedHandler` 1, `WithNotFoundHandler` 1, `WithReadTimeout` 1, `WithSafeParams` 1, `WithWriteTimeout` 1

## 9. Migration plan

**Phase 0: make vayu safe.** Fix 2.1 to 2.5, then 2.6. Add a regression test for each. Done when the probes in this document pass.

**Phase 1: match behaviour.** Run global middleware on 404/405/OPTIONS; support `:id?` and fh constraint syntax; decide on default security headers, default limits and error body format.

**Phase 2: compatibility layer.** Prefer one `vayu/fhcompat` package over changing vayu's core API: `Next`-style middleware adapter, variadic route registration, `With*` options, `Status*` constants, `NewHTTPError`, `Cookie`, `Param` and default arguments, `Test` returning `*http.Response`. It needs a `Next` hook in vayu's context. Drive its scope from 8.3 and Appendix A, not from all of fh.

**Phase 3: port the features you use.** `storage/kv`, sessions, rate limiter with shared store, logger, CORS, CSRF, secure transport, response signing, validation rules, `fh-contrib`.

**Phase 4: migrate projects**, smallest first, each with its tests passing and a comparison of status codes, headers and error bodies against the fh build.

**Decide separately:** MIRA, continuity and FHX are transports rather than web framework features. Keeping them as their own module avoids moving them into vayu.

### Acceptance checklist per project

- [ ] Builds with no `github.com/oarkflow/fh` import
- [ ] Existing tests pass
- [ ] Panic, header injection and spoofed-IP probes pass
- [ ] Security headers on 200, 404 and 405 match the fh build
- [ ] Body, header, connection and timeout limits set explicitly
- [ ] Clients that parse error bodies still work
- [ ] Sessions and cookies issued before the switch are handled (expect users to sign in again unless formats are matched; formats not compared)

## 10. Method and limits

- Signatures: `go/types` over the root package of both modules (platform: macOS; build-tagged files for other systems were not type-checked).
- Probes: small programs in a temporary directory, run on macOS against both local checkouts. Neither repository's code was changed; this file is the only addition.
- Project usage: text scan, not type-checked.
- **Not compared:** performance, HTTP/2 and HTTP/3 conformance, TLS and ACME behaviour, subpackage internals (`cluster`, `kernel`), most middleware not listed in 7.1, and the test suites of either project were not run.
- "No equivalent found" means none turned up in the searches made, not proof of absence.

## Appendix A. Method-by-method: Ctx, App, Group

Signatures are type-checked. Counterparts for names that differ were matched by reading vayu's exported API; they were not executed, so treat behaviour as unverified unless section 2 or 3 covers it.

- **same** / **same name, new signature**: vayu has the name.
- **equivalent**: another name or shape does the job.
- **partial**: covers part of it, or needs extra code.
- **none**: nothing found.

### Ctx (148 fh methods)

| fh method | Status | fh signature | vayu |
|---|---|---|---|
| `AcceptCH` | equivalent | `(hints ...string)` | `c.Set(header, value)` |
| `Accepts` | equivalent | `(offers ...string) string` | `c.Negotiate(offers...)` |
| `AcceptsCharsets` | **none** | `(offers ...string) string` | read the header with `c.Get` |
| `AcceptsEncodings` | **none** | `(offers ...string) string` | read the header with `c.Get` |
| `AcceptsLanguages` | **none** | `(offers ...string) string` | read the header with `c.Get` |
| `AddBodyTransform` | partial | `(fn func([]byte) ([]byte, error))` | wrap the handler and rewrite with `c.ResponseBody` / `c.SetResponseBody`, or `Hooks.PostHandler` |
| `AllParams` | same | `() map[string]string` | `() map[string]string` |
| `App` | same | `() *App` | `() *App` |
| `Append` | same name, new signature | `(key string, value string)` | `(key string, value string) Ctx` |
| `Attachment` | partial | `(filename string) Ctx` | `c.Download(path, name)`, or set `Content-Disposition` |
| `Audit` | partial | `() AuditRecorder` | `AuditLedger.Append` |
| `AutoETag` | equivalent | `() Ctx` | `c.CheckETag()` |
| `BaseURL` | partial | `() string` | build from `c.Host()`; no scheme accessor found |
| `Bind` | same | `(v any) error` | `(v any) error` |
| `BindForm` | equivalent | `(v any) error` | `c.Bind(v)` handles urlencoded forms |
| `BindHeader` | equivalent | `(v any) error` | `c.BindHeaders(v)` |
| `BindJSON` | same | `(v any) error` | `(v any) error` |
| `BindQuery` | same | `(v any) error` | `(v any) error` |
| `Body` | same | `() []byte` | `() []byte` |
| `BodyCopy` | partial | `() []byte` | copy `c.Body()` yourself |
| `BodyParser` | equivalent | `(v any) error` | `c.Bind(v)`; multipart is not bound, use `c.FormFile` / `c.FormValue` |
| `BodyRaw` | equivalent | `() []byte` | `c.Body()` |
| `CaptureResponseBody` | equivalent | `()` | not needed: `c.ResponseBody()` reads the buffered body |
| `ClearCookie` | same name, new signature | `(name ...string)` | `(name string)` |
| `ClearSiteData` | equivalent | `(directives ...string)` | `c.Set(header, value)` |
| `Compensate` | **none** | `(fn func(context.Context) error)` | workflow nodes have retries but no compensation API found |
| `ConnectProtocol` | **none** | `() string` |  |
| `Context` | same | `() context.Context` | `() context.Context` |
| `CookieParser` | **none** | `(v any) error` | read with `c.AllParams()` / `c.Cookies()` |
| `CriticalCH` | equivalent | `(hints ...string)` | `c.Set(header, value)` |
| `Deadline` | equivalent | `() (time.Time, bool)` | `c.Context().Deadline()` / `.Done()` / `.Err()` |
| `DelCookie` | equivalent | `(name string)` | `c.ClearCookie(name)` |
| `Done` | equivalent | `() <-chan struct{}` | `c.Context().Deadline()` / `.Done()` / `.Err()` |
| `Download` | same name, new signature | `(filename string, downloadName ...string) error` | `(path string, filename string) error` |
| `EarlyHint` | **none** | `(uri string) bool` | no 1xx response API |
| `EarlyHintsWithHeaders` | **none** | `(uri string, attrs map[string]string) bool` | no 1xx response API |
| `EchoBody` | equivalent | `(contentType ...string) error` | `c.SendBytes(c.Body())` |
| `EchoJSON` | equivalent | `(validate ...bool) error` | `c.JSON(c.JSONData())` |
| `Err` | equivalent | `() error` | `c.Context().Deadline()` / `.Done()` / `.Err()` |
| `ErrorReport` | **none** | `(err error) ErrorReport` |  |
| `ErrorResponse` | equivalent | `(err error) error` | return `vayu.NewError(code, msg)` or `vayu.Err(status, msg)`; rendering follows `App.SetErrorOptions` |
| `File` | equivalent | `(filename string) error` | `c.SendFile(path)` |
| `FirstCookie` | equivalent | `() string` | `c.Cookie(name)` |
| `Flash` | equivalent | `(key string, value ...any) any` | `c.Sess().Flash(key, value)` (needs sessions) |
| `FlashAll` | equivalent | `() map[string]any` | `c.Sess().Flashes()` |
| `FormFile` | same name, new signature | `(field string) (*MultipartFile, error)` | `(name string) (*UploadedFile, error)` |
| `Format` | partial | `(handlers map[string]HandlerFunc) error` | `switch c.Negotiate(...)` |
| `Fresh` | partial | `() bool` | `c.CheckETag()` |
| `Get` | same name, new signature | `(name string, defaults ...string) string` | `(key string) string` |
| `GetCookie` | equivalent | `(name string) string` | `c.Cookie(name)` |
| `GetHeaders` | equivalent | `() map[string][]string` | `c.Headers()` (lower-case keys, `map[string][]string`) |
| `GetReqHeaders` | equivalent | `() map[string][]string` | `c.Headers()` (lower-case keys, `map[string][]string`) |
| `GetRespHeader` | **none** | `(name string, defaults ...string) string` | only `c.HasResponseHeader(k)` found |
| `GetRespHeaders` | **none** | `() map[string][]string` | only `c.HasResponseHeader(k)` found |
| `HTML` | same | `(s string) error` | `(s string) error` |
| `HasResponseCookies` | equivalent | `() bool` | `c.HasResponseHeader("Set-Cookie")` |
| `HeaderParser` | equivalent | `(v any) error` | `c.BindHeaders(v)` |
| `Hijack` | partial | `(handler func(*ResponseConn) error) error` | `c.WebSocket()` or `c.Tunnel(addr)`; no raw connection takeover found |
| `Hostname` | equivalent | `() string` | `c.Host()` |
| `IP` | same name, new signature | `() string` | `(trustedProxies ...string) string` |
| `IPs` | equivalent | `() []string` | split `c.Get("X-Forwarded-For")` |
| `IsFromLocal` | equivalent | `() bool` | one line over `c.Get` / `c.RemoteIP()` |
| `IsXHR` | equivalent | `() bool` | one line over `c.Get` / `c.RemoteIP()` |
| `JSON` | same | `(v any) error` | `(v any) error` |
| `JSONAppend` | equivalent | `(fn JSONAppendFunc) error` | `c.JSONBuilder()` |
| `JSONBytes` | equivalent | `(b []byte) error` | `c.JSONString(string(b))`, or `SendBytes` plus `SetContentType` |
| `JSONP` | **none** | `(data any, callback ...string) error` |  |
| `JSONString` | same | `(s string) error` | `(s string) error` |
| `LastEventID` | same | `() string` | `() string` |
| `Ledger` | partial | `(action string, resource string, resourceID string, before []byte, after []byte) error` | `AuditLedger.Append` |
| `Lifecycle` | **none** | `() *RequestLifecycle` | workflow nodes have retries but no compensation API found |
| `Links` | equivalent | `(link ...string)` | `c.Set` / `c.Append` |
| `Locals` | same name, new signature | `(key string, value ...any) any` | `(key string, v ...any) any` |
| `Location` | equivalent | `(path string)` | `c.Set` / `c.Append` |
| `Method` | same | `() string` | `() string` |
| `MethodBytes` | equivalent | `() []byte` | `[]byte(c.Method())` |
| `MultipartForm` | equivalent | `() (*MultipartForm, error)` | `c.FormFiles`, `c.FormValue`, `c.MultipartReader()` |
| `Next` | equivalent | `() error` | call `next(c)` inside `func(next) Handler` |
| `OnBeforeResponse` | partial | `(fn func(Ctx) error)` | wrap the handler and rewrite with `c.ResponseBody` / `c.SetResponseBody`, or `Hooks.PostHandler` |
| `OriginalURL` | equivalent | `() string` | `c.Path()` plus `c.RawQuery()` |
| `Param` | equivalent | `(name string) string` | `c.Params(name)` |
| `Params` | same name, new signature | `(name string, defaults ...string) string` | `(key string) string` |
| `ParamsInt` | same name, new signature | `(key string) (int, error)` | `(key string) int` |
| `ParamsParser` | **none** | `(v any) error` | read with `c.AllParams()` / `c.Cookies()` |
| `Path` | same | `() string` | `() string` |
| `Problem` | same name, new signature | `(p Problem) error` | `(status int, title string, detail string) error` |
| `ProblemDetails` | equivalent | `(status int, title string, detail string, typeURI string) error` | `c.Problem(status, title, detail)` |
| `Protocol` | same | `() string` | `() string` |
| `Query` | same name, new signature | `(name string, def ...string) string` | `(key string) string` |
| `QueryBool` | equivalent | `(key string, def ...bool) bool` | `strconv` over `c.Query` |
| `QueryFloat` | equivalent | `(key string, def ...float64) float64` | `strconv` over `c.Query` |
| `QueryInt` | same name, new signature | `(key string, def ...int) int` | `(key string, def int) int` |
| `QueryMultiple` | **none** | `(name string) []string` | use `c.BindQuery` into a slice field (not verified) |
| `QueryParser` | equivalent | `(v any) error` | `c.BindQuery(v)` |
| `Queue` | equivalent | `() Queue` | `c.App().Publish(...)` or `c.App().Jobs()` |
| `Range` | **none** | `(size int64) ([]ByteRange, error)` | static files and `SendFile` were not checked for a reusable parser |
| `Redirect` | same name, new signature | `(location string, code ...int) error` | `(location string, status ...int) error` |
| `RedirectBack` | equivalent | `(fallback string, code ...int) error` | `c.Redirect(c.Get("Referer"))`, validate the target |
| `RedirectTo` | equivalent | `(name string, params map[string]string, code ...int) error` | `c.Redirect(app.URLFor(...))` |
| `RedirectWithFlash` | equivalent | `(location string, code int, flash map[string]any) error` | `c.Sess().Flash(...)` then `c.Redirect(...)` |
| `Reliability` | partial | `() *Reliability` | `cluster.MemoryInbox` / `MemoryOutbox`, `DurableQueue` |
| `Render` | same name, new signature | `(name string, data any, layout ...string) error` | `(name string, data any) error` |
| `RequestHeader` | equivalent | `() *RequestHeader` | `c.Get(name)` |
| `RequestPreference` | **none** | `(name string) bool` |  |
| `RequestPriority` | **none** | `() HTTPPriority` |  |
| `Responded` | **none** | `() bool` |  |
| `ResponseBody` | same | `() []byte` | `() []byte` |
| `ResponseHeader` | **none** | `(name string) string` | only `c.HasResponseHeader(k)` found |
| `Rewrite` | partial | `(target string) error` | `c.SetPath(p)` changes the path but does not route again |
| `RunCompensations` | **none** | `() error` | workflow nodes have retries but no compensation API found |
| `RunReliableEndpoint` | partial | `(policy ReliabilityPolicy, endpoint HandlerFunc) error` | `Idempotency` middleware plus your own enqueue |
| `SSE` | partial | `(fn func(*SSE) error) error` | `c.StartSSE()`, `c.SSEvent`, `c.SSEComment` |
| `SSEvent` | same | `(event string, data any) error` | `(event string, data any) error` |
| `SafeErrorResponse` | equivalent | `(err error) error` | return `vayu.NewError(code, msg)` or `vayu.Err(status, msg)`; rendering follows `App.SetErrorOptions` |
| `SaveFile` | equivalent | `(file *MultipartFile, dst string) error` | `c.FormFile(f)` then `.Save(path)`, or `c.StreamUploadToFile` |
| `Secure` | **none** | `() bool` | no TLS state on `Ctx`; check `c.Protocol()` or a proxy header |
| `Send` | equivalent | `(b []byte) error` | `c.SendBytes` |
| `Send103EarlyHints` | **none** | `(links []string) bool` | no 1xx response API |
| `SendBytes` | same | `(b []byte) error` | `(b []byte) error` |
| `SendContinue` | **none** | `() error` | no 1xx response API |
| `SendFile` | same name, new signature | `(filename string) error` | `(path string) error` |
| `SendInformational` | **none** | `(status int, headers map[string]string) bool` | no 1xx response API |
| `SendStatus` | equivalent | `(code int) error` | `c.Status(code)` then return nil |
| `SendStream` | equivalent | `(r io.Reader) error` | `c.Stream(contentType, r)` |
| `SendStreamLength` | partial | `(r io.Reader, size int64) error` | `c.Stream` (chunked; no declared length) |
| `SendString` | same | `(s string) error` | `(s string) error` |
| `ServerInbox` | partial | `() *Inbox` | `cluster.MemoryInbox` / `MemoryOutbox`, `DurableQueue` |
| `ServerOutbox` | partial | `() *Outbox` | `cluster.MemoryInbox` / `MemoryOutbox`, `DurableQueue` |
| `Set` | same name, new signature | `(key string, value string)` | `(key string, value string) Ctx` |
| `SetAltSvc` | equivalent | `(value string) Ctx` | `c.Set("Alt-Svc", v)` or `Config.AltSvc` |
| `SetContext` | same | `(ctx context.Context)` | `(ctx context.Context)` |
| `SetCookie` | same name, new signature | `(cookie *Cookie)` | `(name string, value string, maxAge int)` |
| `SetPreferenceApplied` | **none** | `(value string) Ctx` |  |
| `SetResponsePriority` | **none** | `(priority HTTPPriority) Ctx` |  |
| `SetTrailer` | same | `(key string, value string)` | `(key string, value string)` |
| `StaleWhileRevalidate` | equivalent | `(d time.Duration)` | `c.Set("Cache-Control", ...)` |
| `Status` | same | `(code int) Ctx` | `(code int) Ctx` |
| `StatusCode` | same | `() int` | `() int` |
| `Stream` | same name, new signature | `(fn func(*StreamWriter) error) error` | `(contentType string, r io.Reader) error` |
| `StreamBody` | equivalent | `(fn func(io.Reader) error) error` | `c.BodyReader()` with `StreamRequestBody` or `Route.Streaming()` |
| `StreamLength` | partial | `(size int64, fn func(*StreamWriter) error) error` | `c.Stream` (chunked; no declared length) |
| `Subdomains` | equivalent | `(offset ...int) []string` | split `c.Host()` |
| `Trailer` | equivalent | `(name string) string` | `c.RequestTrailer(name)` / `c.SetTrailer` |
| `TransformBody` | partial | `(fn func([]byte) ([]byte, error))` | `c.Body()` then `c.SetBody` |
| `Type` | equivalent | `(mime string) Ctx` | `c.SetContentType(mime)` |
| `Upgrade` | equivalent | `(protocol string, handler func(net.Conn) error) error` | `c.WebSocket()` |
| `Vary` | equivalent | `(fields ...string)` | `c.Set` / `c.Append` |
| `XML` | equivalent | `(v any) error` | `codecs.XMLCodec` then `c.SendBytes`, set content type |

### App (109 fh methods)

| fh method | Status | fh signature | vayu |
|---|---|---|---|
| `Add` | equivalent | `(method string, path string, handlers ...HandlerFunc) *App` | `app.Method(method, path, h)` or `app.Route(method, path).Use(...).Then(h)` |
| `AddHealthCheck` | same name, new signature | `(name string, timeout time.Duration, fn func(context.Context) error) *App` | `(name string, fn HealthCheck) *App` |
| `All` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(path string, h Handler)` |
| `AllTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.Handle[Req,Res](app, method, path, fn)` (register each method for All) |
| `ComplianceControls` | partial | `() []ComplianceControl` | `app.MountCompliance()` |
| `ComplianceReport` | partial | `() ComplianceReport` | `app.MountCompliance()` |
| `Connect` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `ConnectTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.Handle[Req,Res](app, method, path, fn)` (register each method for All) |
| `Delete` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `DeleteTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.HandleGet` / `HandlePost` / ... or `vayu.GetT` / `PostT` |
| `EnableComplianceEndpoints` | partial | `(prefix string, middleware ...HandlerFunc) *App` | `app.MountCompliance()` |
| `EnableDocs` | equivalent | `(path string) *App` | `app.MountSwaggerUI()` |
| `EnableHealth` | equivalent | `(prefix string, middleware ...HandlerFunc) *App` | `app.MountHealth()` |
| `EnableOpenAPI` | equivalent | `(path string, cfg OpenAPIConfig) *App` | `app.MountOpenAPI(path, title, version)` |
| `EnableRouteList` | partial | `(path string, middleware ...HandlerFunc) *App` | `app.MountCompliance()` routes endpoint, or `app.Routes()` |
| `EnableRuntime` | partial | `(prefix string, middleware ...HandlerFunc) *App` | `app.MountStats(prefix)` |
| `EnableSecurityEvents` | **none** | `(path string) *SecurityEventStream` |  |
| `EnableSwaggerUI` | equivalent | `(prefix string) *App` | `app.MountSwaggerUI()` |
| `ErrorCount` | partial | `(code string) uint64` | `app.Metrics()` |
| `Exchange` | same name, new signature | `(path string, cfg ExchangeConfig, handler ExchangeHandler) *App` | `(p string, h Handler) *Route` |
| `Get` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `GetTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.HandleGet` / `HandlePost` / ... or `vayu.GetT` / `PostT` |
| `Group` | same name, new signature | `(prefix string, handlers ...HandlerFunc) *Group` | `(prefix string, mw ...Middleware) *Group` |
| `HTTP3Handler` | partial | `() http.Handler` | `app.ListenHTTP3` / `StartHTTP3TLS` serve the app; no `http.Handler` getter |
| `HTTP3Stats` | partial | `() HTTP3Stats` | `app.CountEvent` counters on the metrics endpoint |
| `HTTP3StatsHandler` | partial | `() HandlerFunc` | `app.CountEvent` counters on the metrics endpoint |
| `Head` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `HeadTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.Handle[Req,Res](app, method, path, fn)` (register each method for All) |
| `HealthCheck` | equivalent | `(path string, config HealthConfig) *App` | `app.AddHealthCheck(name, fn)` |
| `HealthStatus` | partial | `(ctx context.Context) (bool, []HealthCheckResult)` | served by `/readyz`; no in-process getter found |
| `Inbox` | partial | `() *Inbox` | `cluster.NewMemoryInbox` / `NewMemoryOutbox` |
| `IsDraining` | equivalent | `() bool` | `app.IsShuttingDown()` |
| `KernelReadiness` | partial | `() KernelReadinessReport` | `vayu.IOUringProbe`, `vayu.Transports()` |
| `KernelRuntimeInfo` | partial | `() KernelRuntimeInfo` | `vayu.IOUringProbe`, `vayu.Transports()` |
| `Listen` | same | `(addr string) error` | `(addr string) error` |
| `ListenAutoTLS` | partial | `(domains []string, cacheDir string) error` | `app.ObtainCertificate`, `NewCertManager(...).TLSConfig()`, then `app.StartTLSConfig` |
| `ListenAutoTLSWithGracefulShutdown` | partial | `(domains []string, cacheDir string) error` | `app.ObtainCertificate`, `NewCertManager(...).TLSConfig()`, then `app.StartTLSConfig` |
| `ListenContext` | equivalent | `(ctx context.Context, addr string) error` | `app.Start(addr)` or `ServeListener`, then `app.Shutdown(ctx)` when the context ends |
| `ListenMIRATLS` | **none** | `(udpAddr string, tcpAddr string, cfg *tls.Config, opts MIRAOptions) (*MIRAServer, error)` | MIRA transport |
| `ListenPrefork` | equivalent | `(addr string, opts ...PreforkOption) error` | `app.Prefork(addr, workers)` (no restart/backoff options) |
| `ListenProxyProtocol` | equivalent | `(addr string, cfg ...ProxyProtocolConfig) error` | `vayu.ProxyProtocolListener(ln, trusted...)` then `app.ServeListener` |
| `ListenTLS` | same | `(addr string, certFile string, keyFile string) error` | `(addr string, certFile string, keyFile string) error` |
| `ListenTLSContext` | equivalent | `(ctx context.Context, addr string, certFile string, keyFile string) error` | `app.StartTLS` plus `Shutdown(ctx)` |
| `ListenTLSProxyProtocol` | partial | `(addr string, certFile string, keyFile string, cfg ...ProxyProtocolConfig) error` | wrap the listener; TLS composition not verified |
| `ListenTLSWithGracefulShutdown` | equivalent | `(addr string, certFile string, keyFile string) error` | `app.ListenTLS` |
| `ListenUnix` | same name, new signature | `(path string) error` | `(path string, perm os.FileMode) error` |
| `ListenUnixContext` | equivalent | `(ctx context.Context, path string) error` | `app.StartUnix` plus `Shutdown(ctx)` |
| `ListenWithGracefulShutdown` | equivalent | `(addr string) error` | `app.Listen` traps SIGINT/SIGTERM unless `DisableSignals` |
| `Logger` | same name, new signature | `() Logger` | `() *StructuredLogger` |
| `Meta` | **none** | `(key string, val any) *App` | `Route` has no metadata or tags |
| `Metrics` | same name, new signature | `() ServerMetrics` | `() *Metrics` |
| `Mount` | same | `(prefix string, sub *App) *App` | `(prefix string, sub *App) *App` |
| `MustStateStore` | equivalent | `(namespace string) kv.Store` | `app.Store()` |
| `Name` | equivalent | `(name string) *App` | `app.Route(...).Name(n).Then(h)`, or set `Route.Name` / `app.Named` |
| `OnClose` | equivalent | `(fn func(net.Conn)) *App` | `Hooks.OnConnectionClose` |
| `OnConnect` | equivalent | `(fn func(net.Conn)) *App` | `Hooks.OnConnection` |
| `OnError` | equivalent | `(fn func(error)) *App` | `app.OnErrorHandler` or `Hooks.OnError` |
| `OnListen` | equivalent | `(fn HookFunc) *App` | `Hooks.OnListen` via `app.AddHook`, or `app.OnReady` |
| `OnRoute` | equivalent | `(fn func(RouteInfo)) *App` | `Hooks.OnRoute` via `app.AddHook` |
| `OnShutdown` | same name, new signature | `(fn HookFunc) *App` | `(fn func(*App)) *App` |
| `OnShutdownContext` | partial | `(fn func(context.Context) error) *App` | `app.OnShutdown` / `OnCleanup` (no context argument) |
| `OpenAPI` | same name, new signature | `() map[string]any` | `(title string, version string) Map` |
| `OpenAPISpec` | equivalent | `() map[string]any` | `app.OpenAPI31()` / `app.OpenAPI(title, version)` |
| `Options` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `OptionsTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.Handle[Req,Res](app, method, path, fn)` (register each method for All) |
| `Outbox` | partial | `() *Outbox` | `cluster.NewMemoryInbox` / `NewMemoryOutbox` |
| `Patch` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `PatchTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.HandleGet` / `HandlePost` / ... or `vayu.GetT` / `PostT` |
| `Post` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `PostTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.HandleGet` / `HandlePost` / ... or `vayu.GetT` / `PostT` |
| `Purge` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `Put` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `PutTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.HandleGet` / `HandlePost` / ... or `vayu.GetT` / `PostT` |
| `Query` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `QueryTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.Handle[Req,Res](app, method, path, fn)` (register each method for All) |
| `Queue` | equivalent | `() *DurableQueue` | `app.Jobs()`, `app.Worker`, `app.Publish` / `Consume` |
| `REF` | partial | `() REFEngine` | `vayu.NewREF()` is a fact DAG; not attached to `App`, different interface |
| `Reliability` | partial | `() *Reliability` | `DurableQueue`, `Idempotency`, `EnableJournal` |
| `Reload` | equivalent | `() error` | `app.Upgrade()` or SIGUSR2 replaces the process without downtime (Unix only) |
| `Report` | equivalent | `(path string, handlers ...HandlerFunc) *App` | `app.Method("REPORT"/"SEARCH", path, h)` |
| `RouteTreeString` | partial | `() string` | `app.MountCompliance()` routes endpoint, or `app.Routes()` |
| `Routes` | same name, new signature | `() []RouteInfo` | `() []*Route` |
| `RuntimeInfo` | partial | `() RuntimeInfo` | `app.MountStats(prefix)` |
| `SafeConfig` | partial | `() SafeConfig` | `app.Config()`, `app.ConfigAll()` |
| `Search` | equivalent | `(path string, handlers ...HandlerFunc) *App` | `app.Method("REPORT"/"SEARCH", path, h)` |
| `Serve` | equivalent | `(ln net.Listener) error` | `app.ServeListener(ln)` (does not block) |
| `ServeContext` | equivalent | `(ctx context.Context, ln net.Listener) error` | `app.Start(addr)` or `ServeListener`, then `app.Shutdown(ctx)` when the context ends |
| `ServeMIRA` | **none** | `(ctx context.Context, server *MIRAServer, handler MIRAChannelHandler) error` | MIRA transport |
| `ServeMIRAWithLimit` | **none** | `(ctx context.Context, server *MIRAServer, maxHandlers int, handler MIRAChannelHandler) error` | MIRA transport |
| `ServeTLS` | partial | `(ln net.Listener, config *tls.Config) error` | `app.StartTLSConfig(addr, cfg)` takes an address, not a listener |
| `SetREF` | partial | `(engine REFEngine) *App` | `vayu.NewREF()` is a fact DAG; not attached to `App`, different interface |
| `Shutdown` | same name, new signature | `() error` | `(ctx context.Context) error` |
| `ShutdownWithContext` | equivalent | `(ctx context.Context) error` | `app.Shutdown(ctx)` |
| `ShutdownWithTimeout` | equivalent | `(d time.Duration) error` | `app.Shutdown(ctx)` |
| `StateStore` | equivalent | `(ctx context.Context, namespace string) (kv.Store, error)` | `app.Store()` |
| `Static` | same name, new signature | `(prefix string, root string, config ...StaticConfig) *App` | `(prefix string, dir string)` |
| `StaticFS` | partial | `(prefix string, filesystem fs.FS, config ...StaticConfig) *App` | `app.MountStaticSecured` serves an `fs.FS` |
| `Tag` | **none** | `(tags ...string) *App` | `Route` has no metadata or tags |
| `Test` | same name, new signature | `(req *http.Request, msTimeout ...int) (*http.Response, error)` | `(req *http.Request) *TestResponse` |
| `Trace` | same name, new signature | `(path string, handlers ...HandlerFunc) *App` | `(p string, h Handler) *Route` |
| `TraceTyped` | equivalent | `(path string, handler any, middleware ...HandlerFunc) *App` | `vayu.Handle[Req,Res](app, method, path, fn)` (register each method for All) |
| `URL` | equivalent | `(name string, params ...map[string]string) (string, error)` | `app.URLFor(name, ...)` |
| `URLWithQuery` | equivalent | `(name string, params map[string]any, query map[string]any) (string, error)` | `app.URLFor(name, ...)` |
| `Use` | same name, new signature | `(handlers ...HandlerFunc) *App` | `(mw ...Middleware) *App` |
| `ValidateKernelProduction` | partial | `() error` | `vayu.IOUringProbe`, `vayu.Transports()` |
| `ValidateSecurity` | partial | `() []SecurityFinding` | `app.ValidateArchitecture()`, `Config.Hardened` |
| `WithDataPolicy` | **none** | `(p DataPolicy) *App` |  |
| `WithRouteSecurity` | partial | `(cfg RouteSecurityConfig) *App` | `Route.Require(capabilities...)` is a different model |
| `WriteAudit` | equivalent | `(ctx context.Context, e AuditEvent) error` | `AuditLedger.Append` |

### Group (33 fh methods)

| fh method | Status | fh signature | vayu |
|---|---|---|---|
| `All` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method` per method |
| `AllTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Connect` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("CONNECT", path, h)` |
| `ConnectTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Delete` | same name, new signature | `(path string, handlers ...HandlerFunc) *Group` | `(p string, h Handler) *Route` |
| `DeleteTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Get` | same name, new signature | `(path string, handlers ...HandlerFunc) *Group` | `(p string, h Handler) *Route` |
| `GetTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Group` | same name, new signature | `(prefix string, handlers ...HandlerFunc) *Group` | `(prefix string, mw ...Middleware) *Group` |
| `Head` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("HEAD", path, h)` |
| `HeadTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Meta` | **none** | `(key string, val any) *Group` |  |
| `Mount` | **none** | `(prefix string, sub *App) *Group` | use `app.Mount(prefix, sub)` |
| `Name` | equivalent | `(name string) *Group` | `Route.Name` |
| `Options` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("OPTIONS", path, h)` |
| `OptionsTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Patch` | same name, new signature | `(path string, handlers ...HandlerFunc) *Group` | `(p string, h Handler) *Route` |
| `PatchTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Post` | same name, new signature | `(path string, handlers ...HandlerFunc) *Group` | `(p string, h Handler) *Route` |
| `PostTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Purge` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("PURGE", path, h)` |
| `Put` | same name, new signature | `(path string, handlers ...HandlerFunc) *Group` | `(p string, h Handler) *Route` |
| `PutTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Query` | same name, new signature | `(path string, handlers ...HandlerFunc) *Group` | `(p string, h Handler) *Route` |
| `QueryTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Report` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("REPORT", path, h)` |
| `Search` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("SEARCH", path, h)` |
| `Static` | partial | `(prefix string, root string, config ...StaticConfig) *Group` | register on `App` with the full prefix (group middleware is not applied) |
| `StaticFS` | partial | `(prefix string, filesystem fs.FS, config ...StaticConfig) *Group` | register on `App` with the full prefix (group middleware is not applied) |
| `Tag` | **none** | `(tags ...string) *Group` |  |
| `Trace` | equivalent | `(path string, handlers ...HandlerFunc) *Group` | `Group.Method("TRACE", path, h)` |
| `TraceTyped` | partial | `(path string, handler any, middleware ...HandlerFunc) *Group` | typed helpers take `*App` only; register with the full path |
| `Use` | same name, new signature | `(handlers ...HandlerFunc) *Group` | `(mw ...Middleware) *Group` |

## Appendix B. Every other top-level fh name, mapped to vayu

All 1377 top-level fh names that vayu does not have under the same name. Each is classified once. Matching was by reading vayu's exported API, not by running it.

| Status | Names |
|---|--:|
| Equivalent in vayu | 170 |
| Partial | 251 |
| Use the Go standard library | 171 |
| No counterpart found | 785 |

### B. Equivalent in vayu

| fh names | vayu / note |
|---|---|
| `HandlerFunc` | `vayu.Handler` |
| `Option` | `vayu.Config` (no functional options) |
| `NewFast`, `NewWithConfig` | `vayu.New()` |
| `WithIdleTimeout`, `WithReadHeaderTimeout`, `WithReadTimeout`, `WithWriteTimeout` | `Config` field: `ReadTimeout`, `ReadHeaderTimeout`, `WriteTimeout`, `IdleTimeout` |
| `WithMaxConcurrentStreams`, `WithMaxHeaderListSize`, `WithMaxRequestBodySize` | `Config` field: `MaxBodyBytes`, `MaxHeaderBytes`, `HTTP2MaxConcurrentStreams` |
| `WithMaxConnections`, `WithMaxConnectionsPerIP`, `WithMaxGoroutines`, `WithMaxHeapBytes`, `WithMaxInFlightRequests`, `WithResourceCheckInterval` | `Config` field: `MaxConns`, `MaxConnsPerIP`, `MaxInFlight`, `MaxGoroutines`, `MaxHeapBytes`, `ResourceCheckInterval` |
| `WithEnableHTTP3`, `WithErrorHandler`, `WithServerHeader`, `WithShutdownTimeout`, `WithStreamRequestBody`, `WithTemplateEngine` | `Config` field: `ServerHeader`, `StreamRequestBody`, `EnableHTTP3`, `ErrorHandler`, `TemplateEngine`, `ShutdownGrace` |
| `WithDisableHTTP2` | `Config.DisableHTTP2` |
| `HookFunc` | `Hooks` functions |
| `ErrorHandler` | `vayu.ErrorHandlerFunc` or `Config.ErrorHandler` |
| `Bind`, `BindForm`, `BindHeader`, `BindJSON`, `BindQuery` | `c.Bind`, `c.BindQuery`, `c.BindJSON`, `c.BindHeaders` |
| `CodecOptions`, `ContentTypeAwareCodec`, `DecodeBody`, `EncodeBody`, `EncoderCodec`, `RegisterCodecAlias`, `RegisterCodecStrict`, `SetCodecOptions` | `vayu.Codec`, `StreamCodec`, `RegisterCodec`, `CodecFor`, `RegisterBodyParser` |
| `JSONAppendFunc`, `JSONAppender`, `JSONDecoder`, `JSONEncoder`, `JSONMarshal`, `JSONMarshaler`, `JSONRawMessage`, `JSONStreamingDecoder`, `JSONUnmarshal`, `JSONUnmarshaler`, `NewJSONDecoder`, `NewJSONEncoder`, `ResettableCodec` | `vayu/json`: `Marshal`, `Unmarshal`, `NewEncoder`, `NewDecoder`, `RawMessage`, `Marshaler`, `Appender` |
| `DecodeForm`, `Form`, `MultipartFile`, `MultipartForm` | `url.Values` via `c.Bind`; `UploadedFile` |
| `AppendJSONString`, `AppendJSONStringContent`, `AppendJSONStringContentBytes`, `JSONField`, `JSONTypeCache`, `JSONTypeSupported`, `JSONValue` | `json.MarshalAppend` |
| `BudgetConfig`, `BudgetFromContext`, `BudgetSplit`, `WithBudget` | `Budget`, `NewBudget`, `BudgetMiddleware` (API differs) |
| `Cookie`, `SameSite`, `SameSiteLax`, `SameSiteNone`, `SameSiteStrict` | `vayu.CookieOptions` (`SameSite` is a string) |
| `DefaultCtx` | `vayu.Ctx` |
| `APIError`, `DependencyFailure`, `ErrorResponse`, `InternalError`, `MethodNotAllowed`, `NewHTTPError`, `PayloadTooLarge`, `PreconditionFailed`, `RateLimited`, `StructuredError`, `Timeout`, `Unavailable`, `UnsupportedMediaType`, `WrapHTTPError` | `vayu.NewError(code, msg)` / `vayu.Err(status, msg)`; also `BadRequest`, `Unauthorized`, `Forbidden`, `NotFound`, `Conflict`, `Unprocessable` |
| `ErrBadRequest`, `ErrConflict`, `ErrForbidden`, `ErrGatewayTimeout`, `ErrInternalServerError`, `ErrMethodNotAllowed`, `ErrNotFound`, `ErrPayloadTooLarge`, `ErrRequestTimeout`, `ErrServiceUnavailable`, `ErrTooManyRequests`, `ErrUnauthorized`, `ErrUnsupportedMediaType` | match on `vayu.ErrorCode(err)` / `ErrorStatus(err)` instead of sentinel values |
| `ErrorCatalog`, `ErrorDefinition` | `vayu.RegisterErrorCode` |
| `FieldError`, `ValidationErrors` | `vayu.ValidationError` |
| `Problem`, `ProblemDetails`, `ProblemDetailsPayload` | `c.Problem` |
| `Request`, `Response` | `client.DoContext` / `DoResponse` with `ClientRequest` / `ClientResult` |
| `CircuitBreaker`, `CircuitConfig`, `ClientBulkhead`, `ClientCircuitBreaker`, `DefaultRetryPolicy`, `ErrClientBulkheadFull`, `ErrClientCircuitOpen`, `ErrClientRedirectLimit`, `NewCircuitBreaker`, `NoRetry`, `RedirectPolicy`, `RetryPolicy` | client options: `ClientRetries`, `ClientRetryStatuses`, `ClientCBThreshold`, `ClientCBCooldown`, `ClientMaxConcurrent`, `ClientMaxRedirects` |
| `BatchResult`, `ClientLoadBalance`, `EndpointSelector`, `FutureResponse`, `NewRoundRobinSelector`, `RoundRobinSelector` | `client.DoAll`, `client.DoBalanced` |
| `ClientAPIKey`, `ClientBasicAuth`, `ClientBearer`, `ClientIdempotency`, `ClientRequestID`, `ClientTraceParent` | `ClientHeader(k, v)` or `ClientRequest.IdempotencyKey` |
| `ClientBodyLimit`, `ClientSecurity`, `ClientSecurityDialContext`, `ErrClientBodyTooLarge`, `ErrClientHostBlocked` | `ClientMaxResponseBytes`; `ClientAllowPrivate(false)` is the default |
| `NewDefaultLogger` | `NewSlogLogger`, `NewStdLogAdapter` |
| `LogAdapter` | `vayu.NewKVLoggerAdapter` wraps a logger with fh's method set |
| `ServerMetrics` | `vayu.Metrics` |
| `ReplaceRequestBody` | `c.SetBody` |
| `JSONSchema`, `OpenAPIConfig`, `RouteInfo`, `Validator` | `JSONSchemaFor`, `app.Routes()`, `app.OpenAPI31()`, `Validatable` |
| `ConstantTimeEqual`, `SignCookie`, `VerifySignedCookie` | `crypto/subtle`; `c.SetSignedCookie` / `c.SignedCookie` |
| `DefaultRedactor`, `NewRedactor`, `RedactSecret`, `RedactValue`, `Redactor` | `vayu.RedactSecrets`, `middlewares.RedactPII` |
| `PrincipalFrom`, `SetPrincipal` | `c.Principal()`, `c.SetPrincipal(p)` |
| `NewProxyProtocolListener`, `ProxyProtocolConfig` | `vayu.ProxyProtocolListener(ln, trusted...)` |
| `Param`, `RoutePattern` | `app.Route`, `app.Routes()` |
| `StreamWriter` | `c.WriteStream`, `c.EndStream`, `c.ResponseWriter()` |
| `Meta`, `TypedDelete`, `TypedGet`, `TypedHandler`, `TypedPatch`, `TypedPost`, `TypedPut`, `TypedResponse` | `vayu.Handle` / `HandleGet` / `HandlePost` / ... , `GetT`, `PostT` |
| `Negotiate` | `c.Negotiate` |

### B. Partial

| fh names | vayu / note |
|---|---|
| `NewEnterprise`, `NewProduction`, `WithHardenedProduction`, `WithMode`, `WithSecureByDefault` | `vayu.New(vayu.Config{Hardened: true})` |
| `WithLogger` | `app.UseLogger` |
| `WithDebug`, `WithEnvironment`, `WithErrorOptions` | `app.SetErrorOptions` |
| `WithHTTP3Options`, `WithRequestBodyTimeout`, `WithSendDateHeader` | `Config.DisableDate` (inverse), `Config.AltSvc`, `QUIC*` fields, `ReadHeaderTimeout` |
| `MethodNotAllowedHandler`, `NotFoundHandler`, `WithMethodNotAllowedHandler`, `WithNotFoundHandler` | `Hooks.OnNotFound` / `OnMethodNotAllowed` |
| `WithRequestHeadHandler` | `Hooks.OnHeaders` runs early; it cannot reject by return value |
| `WithAllowedHosts`, `WithContentSecurityPolicy` | `middlewares/hostguard`, `helmet` |
| `ErrSharedStateUnavailable`, `SharedStateProvider`, `WithSharedState` | `Config.Store` / `app.SetStore` |
| `WithReliability` | `app.EnableJournal`, `Idempotency`, `DurableQueue` |
| `REFEngine` | `vayu.REF` (different interface) |
| `AuditEvent`, `HashChainAuditSink`, `LedgerEntry`, `MerkleAuditMiddleware`, `MerkleAuditSink`, `MerkleCheckpoint`, `MerkleConfig`, `NewHashChainAuditSink`, `NewMerkleAuditSink`, `VerifyChain`, `VerifyCheckpoint` | `AuditLedger`, `AuditEntry`, `NewAuditLedger` (in memory, Merkle root and `Verify`) |
| `RenderStartupBanner`, `StartupBannerConfig`, `StartupBannerData`, `StartupBannerLine`, `WithStartupBanner`, `WithStartupBannerColor`, `WithStartupBannerDisabled`, `WithStartupBannerName`, `WithStartupBannerOutput`, `WithStartupBannerSubtitle`, `WithStartupBannerVersion` | `Config.Banner`, `Config.DisableStartupMessage`, `app.Banner()` |
| `ComplianceBusiness`, `ComplianceConfig`, `ComplianceControl`, `ComplianceEnterprise`, `ComplianceFinancial`, `ComplianceGovernment`, `ComplianceHealthcare`, `ComplianceInternal`, `ComplianceProfessional`, `ComplianceProfile`, `CompliancePublicAPI`, `ComplianceReport`, `ComplianceSecurityStrict`, `ComplianceWebhook`, `Mode`, `ModeDevelopment`, `ModeEnterprise`, `ModeFast`, `ModeProduction`, `ModeStrict`, `SafeConfig`, `SecurityFinding` | `app.MountCompliance`, `Config.Hardened` |
| `ConfigGeneration`, `ConfigGenerationMiddleware`, `ConfigReloader`, `NewConfigReloader`, `ReloadHook`, `ReloadResult` | `WatchConfigFile`, `Config.EnvReload`, `Hooks.OnConfigReload` |
| `DeploymentSecurityConfig` | `Config.Hardened`, `app.ValidateArchitecture` |
| `ErrBodyTooLarge`, `LimitRequestBody`, `RequestBodyLimitError` | `Config.MaxBodyBytes`, `middlewares/bodylimit` |
| `SetClientIP` | `middlewares/realip` |
| `ErrorReport`, `NewPanicError`, `PanicError` | `Hooks.OnPanic`, `middlewares/recover` |
| `ExchangeConfig`, `ExchangeHandler` | `app.Exchange(path, h)` registers the `EXCHANGE` verb |
| `HealthCheckResult`, `HealthConfig`, `HealthProbe`, `HealthResponse` | `vayu.HealthCheck`, `app.AddHealthCheck`, `app.MountHealth` |
| `AltSvcMiddleware`, `HTTP3ExtendedConnectProtocol`, `HTTP3Options`, `HTTP3Stats`, `HTTP3Stream`, `HTTP3Tunnel` | `Config.QUIC*`, `Config.AltSvc`, `c.Tunnel` |
| `GetJSON`, `PostJSON`, `PutJSON` | marshal with `vayu/json`, then `client.Do` |
| `ClientMetrics`, `ClientStatsMetrics`, `NopClientMetrics` | `client.Stats` / `CircuitState` |
| `MultipartStreamOptions`, `MultipartStreamPart`, `StreamMultipart` | `MultipartReader`, `StreamUploadToFile`, `SaveStreamLimit` |
| `DefaultKernelConfig`, `HighPerformanceKernelConfig`, `KernelBackend`, `KernelBackendAuto`, `KernelBackendEpoll`, `KernelBackendEventPorts`, `KernelBackendIOCP`, `KernelBackendIOUring`, `KernelBackendKqueue`, `KernelBackendNative`, `KernelBackendPollset`, `KernelBackendStandard`, `KernelCapabilities`, `KernelConfig`, `KernelProfile`, `KernelProfileBalanced`, `KernelProfileCompatibility`, `KernelProfileLatency`, `KernelProfileThroughput`, `KernelReadinessError`, `KernelReadinessInfo`, `KernelReadinessIssue`, `KernelReadinessReport`, `KernelReadinessSeverity`, `KernelReadinessWarning`, `KernelRuntimeInfo`, `ProbeKernel`, `ProductionKernelConfig`, `WithKernel`, `WithKernelDefaults` | `Config.Reactor` (`epoll`, `io_uring`), `ReactorInline`, `Cells`, `RegisterTransport`, `IOUringProbe` |
| `ErrDuplicateInboxMessage`, `Inbox`, `InboxDedupeKey`, `InboxEvent`, `InboxMessage`, `InboxStore`, `MemoryOutboxInboxStore`, `NewMemoryOutboxInboxStore`, `NewMemoryOutboxInboxStoreWithLimit`, `NewStoredOutbox`, `Outbox`, `OutboxConfig`, `OutboxDispatcher`, `OutboxEvent`, `OutboxMessage`, `OutboxStore`, `StoredOutbox` | `cluster.OutboxStore`, `InboxStore`, `MemoryOutbox`, `MemoryInbox`, `OutboxRecord`, `PartitionConsumer` |
| `DurableQueueConfig`, `ErrQueueEmpty`, `ErrQueueJobIDConflict`, `FileQueueStorage`, `FileQueueStorageConfig`, `MultiReplicaQueueKeyConcurrencyStorage`, `MultiReplicaQueueStorage`, `OpenDurableQueue`, `OpenFileQueueStorage`, `Queue`, `QueueConcurrencyLeaseStorage`, `QueueEvent`, `QueueFailedOperator`, `QueueHandler`, `QueueJanitor`, `QueueJob`, `QueueJobDeferrer`, `QueueJobLister`, `QueueJobSnapshot`, `QueueLeaseRenewer`, `QueueStats`, `QueueStorage`, `SanitizeQueueJobSnapshot` | `DurableQueue`, `QueueMessage`, `Broker`, `Job` (no pluggable storage, leases or job listing) |
| `HeaderIdempotencyKey`, `HeaderReplayed`, `HeaderRequestID`, `IdempotencyAborter`, `IdempotencyConflict`, `IdempotencyDecision`, `IdempotencyJanitor`, `IdempotencyNew`, `IdempotencyProcessing`, `IdempotencyRecord`, `IdempotencyReplay`, `IdempotencyRepository`, `IdempotencyStore`, `OpenIdempotencyStore` | `Idempotency` middleware, `IdempotencyConfig` |
| `AtomicHandoff`, `NewReliability`, `OpenRequestJournal`, `Reliability`, `ReliabilityConfig`, `ReliabilityPolicy`, `ReliabilityTx`, `RequestJournal`, `RequestJournalEntry`, `RequestJournalStore` | `app.EnableJournal` records workflow runs, not requests; no transaction API |
| `DataClass`, `RouteSecurity`, `RouteSecurityConfig` | `Route.Require` is a different model |
| `AtomicJob`, `AtomicJobOptions`, `AtomicJobResult`, `PriorityHigh`, `PriorityLow`, `PriorityNormal` | `app.Jobs()` |
| `DefaultRedactionConfig`, `MaskCard`, `MaskEmail`, `RedactPartial`, `RedactReplace`, `RedactionConfig`, `RedactionMode` | `middlewares.RedactPII` |
| `PreforkConfig`, `PreforkOption`, `WithPreforkReadyTimeout`, `WithPreforkRestartBackoff`, `WithPreforkShutdownTimeout`, `WithPreforkWorkerReactors`, `WithPreforkWorkers` | `app.Prefork(addr, workers)` takes no options |
| `RequireAuth`, `RequirePermission`, `RequireRole`, `RequireScope` | `middlewares/rbac.RequirePermission`, `Principal.HasRole`, `app.Authorize`, `harden.RequireAuth` |
| `StaticJSON`, `StaticJSONBytes`, `StaticText` | write a one-line handler |
| `RuntimeInfo` | `app.MountStats` |
| `SLO`, `SLOSnapshot`, `SLOTrackerConfig` | `SLOTracker` (`Record`, `BurnRate`, `Middleware`) |
| `SSE`, `SSEEvent`, `SSEvent` | `c.StartSSE`, `c.SSEvent`, `c.SSEComment`; no controller or event struct |
| `ACMEOptions`, `NewACMEManager` | `app.ObtainCertificate` (http-01), `NewCertManager` |
| `CertificateReloader`, `NewCertificateReloader`, `NewOCSPStapler`, `NewServerTLSConfig`, `OCSPStapler`, `ServerTLSOptions` | `NewCertManager` (renewal), `Config.OCSPStaple`, `app.TLSHardening`, `app.StartTLSConfig` |
| `StreamJSON`, `StreamNDJSON`, `TypedStream` | `codecs.NDJSONCodec` with `c.WriteStream` |
| `ValidateConfig`, `ValidateStruct`, `ValidateStructWith` | `vayu.Validate` (five rules only, see 6.2) |
| `ValidateHeaders`, `ValidateMiddleware`, `ValidateQuery` | `c.BindQuery` / `c.BindHeaders` validate; typed handlers can implement `Validatable` |

### B. Use the Go standard library

| fh names | vayu / note |
|---|---|
| `StatusAccepted`, `StatusAlreadyReported`, `StatusBadGateway`, `StatusBadRequest`, `StatusConflict`, `StatusContinue`, `StatusCreated`, `StatusEarlyHints`, `StatusExpectationFailed`, `StatusFailedDependency`, `StatusForbidden`, `StatusFound`, ... (125 constants and helpers) | `net/http` status constants and `http.StatusText` |
| `MethodCHECKOUT`, `MethodCONNECT`, `MethodCONNECTStr`, `MethodCOPY`, `MethodCopy`, `MethodDELETE`, `MethodDELETEStr`, `MethodGET`, `MethodGETStr`, `MethodHEAD`, `MethodHEADStr`, `MethodLOCK`, ... (46 constants and helpers) | `net/http` method constants; custom verbs as strings (vayu registers extension methods itself) |

### B. No counterpart found

| fh names | vayu / note |
|---|---|
| `Ampersand`, `AmpersandBytes`, `AppendHeader`, `AppendHeaderBytes`, `Bytes`, `CR`, `CRBytes`, `CRLF`, `CRLFBytes`, `CacheImmutable`, `CacheMaxAge`, `CacheMaxStale`, ... (573 constants and helpers) | header, MIME, token and byte-slice constants: vayu exports none; use string literals |
| `OptionsHandler`, `WithBaseContext`, `WithCaptureResponseBody`, `WithCompliance`, `WithComplianceEndpointAuth`, `WithConnContext`, `WithDeploymentSecurityGate`, `WithDisableH2C`, `WithDisableKeepAlive`, `WithDisablePanicRecovery`, `WithHTTP2IdleTimeout`, `WithHTTP3IdleTimeout`, `WithHandlerTimeout`, `WithMaxBufferedRequestBytes`, `WithMaxBufferedResponseBytes`, `WithMaxHeaderCount`, `WithMaxRequestLineSize`, `WithOptionsHandler`, `WithReadBufferSize`, `WithSafeParams`, `WithSendKeepAliveHeader`, `WithTLSHandshakeTimeout`, `WithWriteBufferSize` | no setting found |
| `ErrAppAlreadyStarted`, `ErrRewrite`, `ErrorCountOverflowCode` |  |
| `AuditConfig`, `AuditRecorder`, `AuditSink`, `AuditSinkCloser`, `FileAuditSink`, `OpenFileAuditSink` | no durable or pluggable audit sink found |
| `BindCookie`, `BindParams`, `ErrInvalidBindTarget`, `FormBinder`, `MultipartBinder` |  |
| `CurrentJSONEngine`, `JSONDecoderConfigurer`, `JSONEncoderConfigurer`, `JSONEngine`, `JSONEngineFuncSet`, `MustSetJSONEngine`, `ResetJSONEngine`, `SetJSONEngine` | vayu has one built-in JSON engine; it cannot be swapped |
| `ResponseConn` |  |
| `DeploymentDirectOrigin`, `DeploymentMode`, `DeploymentTrustedEdge` |  |
| `ErrBufferedBodyBudget`, `ErrInvalidChunkedBody`, `ErrResponseBodyTooLarge` |  |
| `ByteRange`, `ErrInvalidCookie`, `ParseCookie` |  |
| `DefaultStaticConfig`, `StaticConfig` | no static configuration type |
| `BytesEqualFold`, `DecodeHeaders`, `DeleteResponseHeader`, `ErrMalformedRequest`, `ErrRequestLineTooLarge`, `HasHeaderToken`, `Header`, `PushPromise`, `RequestHeader`, `StrEqFold`, `TrimOWS`, `ValidToken` | low-level header parsing helpers and types |
| `HTTP3Client`, `HTTP3ClientConfig`, `NewHTTP3Client` | vayu has an HTTP/3 server but no exported HTTP/3 client |
| `HTTP3SendEarlyHints` | no 103 Early Hints |
| `ErrHijackHTTP2`, `ErrInvalidUpgrade`, `WriteAll` |  |
| `ClientBearerTokenSource`, `ClientCache`, `ClientError`, `ClientErrorKind`, `ClientEvent`, `ClientGzipRequest`, `ClientHMACSigner`, `ClientHooks`, `ClientLogger`, `ClientMiddleware`, `ClientRateLimit`, `ClientRecover`, `ClientRequireStatus`, `ClientTraceContext`, `EndpointHealth`, `ErrClientNoHealthyEndpoints`, `File`, `FilePath`, `HealthAwareSelector`, `HealthSelectorConfig`, `MemoryHTTPCache`, `NewHealthAwareSelector`, `NewMemoryHTTPCache`, `ServiceClient`, `TokenSource`, `TokenSourceFunc`, `UploadFile` | no token source, response cache, signing, gzip, middleware or hook chain, upload helper or health-aware selector found |
| `ClientErrBudget`, `ClientErrNetwork`, `ClientErrPanic`, `ClientErrProtocol`, `ClientErrRedirect`, `ClientErrSecurity`, `ClientErrStatus`, `ClientErrTLS`, `ClientErrTimeout`, `ErrClientBodyStreamed`, `ErrClientCustomTransportSecurityUnsupported`, `ErrClientHTTPSRequired`, `ErrClientInvalidURL`, `ErrClientProxySecurityUnsupported`, `ErrClientRedirectBlocked`, `ErrClientStatus`, `ErrClientUpstreamBudgetExceeded` | typed client errors |
| `DialMIRATLS`, `MIRAChannel`, `MIRAChannelConfig`, `MIRAChannelHandler`, `MIRAClient`, `MIRAOptions`, `MIRAServer`, `MIRASession`, `NewMIRAClient` | MIRA transport |
| `BuildXDP`, `DefaultXDPPinPath`, `DetachXDP`, `ErrXDPUnsupported`, `NewXDPManager`, `XDPConfig`, `XDPManager`, `XDPMode`, `XDPModeGeneric`, `XDPModeNative`, `XDPModeOffload` | no XDP support |
| `ReplaceRequestBodyReader` |  |
| `DataPolicy`, `DeterministicIdempotencyKey`, `EmitSecurityEvent`, `ErrEnvelopeAADMismatch`, `ErrEnvelopeHashMismatch`, `LifecycleState`, `MaintenanceReport`, `NewSecurityEventStream`, `OpenEnvelope`, `RequestLifecycle`, `SealEnvelope`, `SecureEnvelope`, `SecurityEvent`, `SecurityEventSink`, `SecurityEventStream` | no data policy, request lifecycle, envelope sealing or security event stream |
| `LifecycleAccepted`, `LifecycleAuthorized`, `LifecycleCompensated`, `LifecycleCompleted`, `LifecycleFailed`, `LifecycleProcessing`, `LifecycleQueued`, `LifecycleReceived`, `LifecycleValidated` | no lifecycle states |
| `BodyCSV`, `BodyField`, `BodyString`, `ExtractPrincipal`, `Extractor`, `FirstString`, `FirstStrings`, `HeaderCSV`, `HeaderString`, `LocalString`, `ParamString`, `PrincipalExtractor`, `PrincipalExtractors`, `PrincipalPermissionsExtractor`, `PrincipalRolesExtractor`, `PrincipalScopesExtractor`, `PrincipalTenantExtractor`, `QueryCSV`, `QueryString`, `RequireValues`, `StaticString`, `StringFrom`, `StringsFrom`, `TenantExtractor`, `TenantID`, `TenantResolver`, `TenantResolverWith`, `UsePrincipal` | no principal extractor builders |
| `HTTPPriority` |  |
| `ErrInvalidProxyHeader`, `ErrProxyReadTimeout`, `ErrUntrustedPeer` |  |
| `CompileRoutePattern`, `ErrRouteNotFound`, `ErrRouteParamMissing`, `NewRouter`, `Router` | router is not exported |
| `SetResponseStreamTransform` |  |
| `CertPinningConfig`, `RequestTLSState`, `TLSStateFromContext`, `WithTLSState` | no certificate pinning, and no TLS state on `Ctx` |
| `PaginatedResponse` |  |
| `NewValidationErrorBuilder`, `RegisterRule`, `ValidationErrorBuilder`, `ValidationRule` | no custom rules or error builder |
