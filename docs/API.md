# Vayu API reference (summary)

Full docs: `go doc github.com/oarkflow/vayu`. Architecture: docs/ARCHITECTURE.md.
Status/limits: docs/STATUS.md. Benchmarks: docs/BENCHMARKS.md.

## App

```go
app := vayu.New(vayu.Config{...})
app.Use(middleware...)
app.Get/Post/Put/Patch/Delete/Head/Options/Query/Connect/Exchange/Trace(path, handler)
app.Route(method, path) *RouteBuilder   // .Use(mw).Then(handler)
app.Group(prefix, mw...) *Group
app.Static(prefix, dir); app.Views(dir)
app.Listen(addr) / Start(addr)          // HTTP/1.1 (+H2 on TLS)
app.ListenTLS(addr, cert, key) / StartTLS
app.StartHTTP3(addr, cert, key)         // QUIC/UDP, same handlers
app.Shutdown(ctx)
app.RegisterMethod(name, semantics)     // custom HTTP methods
app.HandleDatagram(fn)                  // QUIC datagrams
app.TCP(addr, handler); app.UDP(addr, handler)
```

Config highlights: `Cells` (SO_REUSEPORT), `Reactor`
("" | "epoll" | "io_uring"), `MaxConns`, timeouts, `AltSvc`,
`QUICRetry`, `QUICMaxEarlyData`, `QPACKCapacity`.

## Ctx

Request: `Method, Path, Host, Protocol, RemoteIP, Params(k), Query(k),
Get(header), Body(), JSONData(), FormValue(k), Cookie(k), IsWebSocket()`
Response: `Status(code), Set(k,v), JSON(v), SendString, SendBytes,
HTML, Render(name, data), Redirect, SendFile, Stream/SSE, WebSocket()`
Workflow: `Var(k, v...), Output(k, v...), Locals(k, v...)`
Errors: `vayu.Err(status, msg)`.

## Workflows

```go
app.Flow("checkout").Then("auth", h).If(cond, a, b).
    Parallel(...).Respond(h).On("error", h)
app.LoadWorkflowJSON(bytes)             // JSON DAG definitions
app.RegisterNode("my.node", handler)
app.EnableJournal(dir); app.ResumeWorkflow(ctx, def, execID)
app.Cron(spec, flow); app.Every(d, flow); app.OnEvent(name, flow)
app.MountAdmin("/admin")                // loopback only by default
app.MountAdminWithAuth("/admin", authMW) // remote API + editor behind auth
```

Built-in JSON nodes: `logic.if`, `logic.switch`, `data.set`,
`data.transform`, `data.validate`, `data.jsonParse`,
`data.jsonStringify`, `data.filter`, `data.map`, `data.merge`,
`data.split`, `data.join`, `data.sort`, `data.aggregate`,
`data.csvParse`, `data.number`, `api.httpCall`, `http.respond`,
`auth.require`, `crypto.hash`, `crypto.uuid`, `crypto.random`,
`encoding.base64`, `encoding.base64Decode`, `url.parse`,
`cache.set`, `cache.get`, `queue.push`, `email.send`, `time.now`,
`text.template`, `file.read`, `file.write`, `event.emit`,
`util.delay`, `util.log`, `util.noop`, `workflow.execute`,
`logic.forEach`, `data.batch`, `kv.set/get/delete` (app.OpenKV),
`sql.query`, `sql.exec` (app.RegisterDB). Error workflows:
`app.OnWorkflowError(name)`.
Triggers: `schedule.cron`, `schedule.interval`, `event.emit`,
plus `app.WebhookTrigger(path, workflow)`,
`app.FileWatchTrigger(path, interval, handler)`,
`app.HTTPPollTrigger(url, interval, onlyOnChange, handler)`,
`app.RSSTrigger(url, interval, handler)`,
`app.WebSocketTrigger(path, workflow)`,
`app.SSETrigger(path, event)`, cron/interval/event/queue
via `Schedule/Every/OnEvent/Consume`.
Node `join: "all"` waits for all incoming edges.
Expressions: `{{ $json.total > 0 && $vars.isAdmin }}`, `$item`
inside filter/map.

## Middleware (v4.6.0)

All in `github.com/oarkflow/vayu/middlewares` unless noted. Every
middleware takes a config struct and/or functional options and honors
Skip / Enabled(false) / ErrorHandler:

Logger, Recover, CORS(+WithConfig), RequestID, SecureHeaders,
SecurityHeaders, Helmet, Compress, RateLimit, PerIPRateLimit,
AuthBearer(+WithConfig), AuthAPIKey(+WithConfig), AuthFunc(+WithConfig),
BasicAuth, JWTAuth, APIKeyAuth, RequireAuth, RequirePermission, CSRF
(+WithConfig), Timeout, CacheControl, NoCache, ResponseCache,
IPAllow/IPDeny(+WithConfig), Maintenance(+WithConfig), APIVersion,
VersionMiddleware, AuditLog, ConcurrencyLimit, AdaptiveConcurrency,
CircuitBreaker.Middleware, Chaos, Coalesce, Rewrite, HTTPSRedirect,
WWWRedirect, TrailingSlashRedirect, MethodOverride, BodyLimit,
ResponseTime, RealIP(+WithConfig), BotGuard, I18n.Middleware,
MeteringMiddleware, SkipAuthMiddleware, StaticPrecompressed.
Core: `vayu.Idempotency`, `vayu.WasmTransform`,
`app.Sessions/MetricsMiddleware/TracingMiddleware/RequestLogger/
PrometheusMiddleware/SpanTracingMiddleware` (all options-configurable).

Config tree: `mw := middlewares.Configure(app)` then `mw.Logger()`,
`mw.Compress()`, `mw.AuthBearer(tokens...)`, `mw.Idempotency()`, ...
reading `middlewares.<snake_name>.<field>` from config/middlewares.go
+ .env (incl. `.enabled`); call-site options override.
`vayu.Version` is the release version string.

## CLI

```
vayu version
vayu doctor                       # io_uring probe, method count
vayu gen-dispatch routes.json     # compile-time static dispatch
vayu gen-template Func page.tmpl  # compile-time template rendering
```

## Examples

api, pages, chat (WebSocket), workflow, all-methods, tcp-udp,
automation, http3, production — under `examples/`.


## Workflow data & context flow

Every node runs in a node-scoped context, so the engine always knows *which node* is acting and *where each piece of data came from*.

**Expression roots** (usable in any `{{ ... }}`):

| Root | Meaning |
|---|---|
| `$vars.x` / `$json.x` / `$input.x` | shared variables / trigger payload |
| `$self` | this node: `name`, `type`, `attempt`, `path`, `step`, `config`, `inputs` |
| `$prev` | the upstream node(s) that fed this step: `node`, `nodes`, `port`, `output`, plus one key per upstream node |
| `$node.<name>` | any executed node: `port`, `status`, `output`, `data` (everything it wrote), `error`, `step`, `path` |
| `$loop` | `index`, `count`, `item`, `path` of the enclosing iterator/loop (`$item`, `$index` still work) |
| `$execution` | `id`, `workflow`, `started_at` |
| `$workflow` | `name`, `version`, `variables` |
| `$lineage.<var>` | `{node, path, step, at}` of the node that last wrote the variable |

**Per-node execution config** (`NodeDef` / BCL `node` attributes): `run_if`, `always_run`, `once`, `inputs` (variable -> expression, evaluated just before the node), `output` (variable exposed as `$node.<n>.output`), `pinned` (fixed output instead of executing), `join`/`join_count`, `edge_mode`, `on_error`, `retry*`, `timeout_ms`, `disabled`, `notes`. Workflow `settings`: `variables` (defaults), `timeout_ms`, `max_steps`, `no_trace_data`.

**Traces** (`GET {admin}/executions`): each `StepTrace` has `seq`, `type`, `port`, `attempt`, `path` (e.g. `outer[1]/inner[0]`), `from` (upstream nodes), `input` (what upstream produced), `mapped`, `output` (exactly the variables this node wrote, even with parallel branches), `config` (secret-looking keys redacted), `pinned`, and for skipped nodes a `reason`. `Execution.lineage` maps every variable to its producing node and `Execution.vars` holds the final values (clipped).
