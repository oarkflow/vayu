# Vayu — Complete Architecture (v4)
## Zero-dependency Go server: router + workflow/DAG engine + page render + API

This document is the complete architecture in one place. It supersedes
v1–v3 and explains the workflow system properly: **triggers, nodes,
edges, ports, branching, conditions, loops, parallel/merge, page
rendering, APIs, data flow, compilation, scheduling, persistence,
security, observability, and the visual editor.**

Constraints carried through every section:
- **Zero dependencies** — Go standard library + raw syscalls + our code.
  `go.mod` has no `require` lines.
- **Fastest** — compiled router, compiled workflow plans, shared-nothing
  core cells, io_uring/epoll reactors, off-heap arenas, zero-alloc hot path.
- **All protocols** — HTTP/1.1, HTTP/2, HTTP/3/QUIC, WebSocket, SSE,
  gRPC, raw TCP, raw UDP, by configuration.
- **All HTTP methods** — GET…DELETE, QUERY, CONNECT, EXCHANGE and any
  custom method via the method registry (§12).
- **Simplified use** — three API levels; workflow power only when asked.

---

## 1. System overview

```
┌────────────────────────────────────────────────────────────────────┐
│ DEVELOPER SURFACES                                                 │
│  Go API (Route/Pipeline/Flow) · Workflow JSON · Visual editor      │
│  Management API (CRUD, deploy, executions, test runs)              │
├────────────────────────────────────────────────────────────────────┤
│ COMPILER (startup / `vayu build` / workflow deploy)                │
│  validate graph → compile conditions → type-check ports →          │
│  optimize → emit match graph + flat execution plans                │
├────────────────────────────────────────────────────────────────────┤
│ WORKFLOW ENGINE                                                    │
│  triggers · nodes · edges · branching · scheduler · journal       │
├────────────────────────────────────────────────────────────────────┤
│ ROUTER ENGINE          │  PAGE ENGINE        │  API ENGINE         │
│  perfect hash + DFA    │  SSR templates,     │  REST/GraphQL/      │
│  all methods/hosts     │  components, cache  │  webhook, OpenAPI   │
├────────────────────────┴─────────────────────┴─────────────────────┤
│ PROTOCOL STATE MACHINES                                            │
│  H1 · H2 · H3/QUIC · WebSocket · SSE · gRPC · raw TCP · raw UDP    │
├────────────────────────────────────────────────────────────────────┤
│ RUNTIME CELLS (1 per CPU core, shared-nothing)                     │
│  io_uring/epoll/kqueue reactor · conn slab · mmap arenas · timers  │
└────────────────────────────────────────────────────────────────────┘
```

One-sentence model: **a workflow is a directed graph of typed nodes
connected by conditional edges, started by a trigger, compiled into a
flat plan, and executed by a scheduler on core cells.** A simple route
is just a workflow with one trigger, one node, and one response edge —
which is why the simple API and the workflow API are the same system,
not two systems glued together.

---

## 2. Core concepts (glossary)

| Concept | Meaning |
|---|---|
| **App** | The whole server: config, routes, workflows, listeners |
| **Trigger** | What starts a workflow execution (HTTP request, schedule, webhook, event…) |
| **Node** | One unit of work: a step with typed input/output **ports** and config |
| **Port** | Named connection point on a node (`main`, `true`, `false`, `error`, `item`…) |
| **Edge** | A connection from one node's output port to another node's input, optionally with a **condition** |
| **Workflow** | A named graph: 1+ triggers, nodes, edges, settings (timeout, concurrency, durability) |
| **Execution** | One run of a workflow, with ID, state, per-node trace, and data |
| **Message / Item** | The data flowing on edges: headers, params, body, variables, node outputs |
| **Condition** | A safe expression on an edge or branch node, compiled at deploy time |
| **Credential** | A named secret reference (API key, DB password) — never stored inside workflow JSON |
| **Plan** | The compiled form of a workflow: flat steps + dependency bitmasks + data slots |

---

## 3. Workflow anatomy

```
                        ┌─────────────┐
   TRIGGER              │  Auth node  │──error──► ┌──────────────┐
 ┌──────────────┐       └──────┬──────┘           │ Respond 401  │
 │ POST /orders ├──────────────┘                  └──────────────┘
 └──────────────┘              │ main
                        ┌──────▼──────┐   true    ┌──────────────┐
                        │ Condition:  ├──────────►│ Charge card  │──┐
                        │ total > 0 ? │           └──────────────┘  │
                        └──────┬──────┘   false   ┌──────────────┐  │ merge
                               └─────────────────►│ Respond 400  │  ▼
                                                  └──────────────┘ ┌────────────┐
                                          ┌───────────────────────►│ Send email │
                                          │  (parallel branch)     └─────┬──────┘
                                          │                              ▼
                                          │                       ┌────────────┐
                                          └──────────────────────►│ Respond 201│
                                                                  └────────────┘
```

Reading it: the **trigger** starts the execution. **Nodes** do work.
**Edges** carry data from an output port to the next node. The
**condition node** branches on an expression. The **error edge** routes
failure somewhere useful instead of crashing the flow. Parallel
branches **merge** before the response. Every box and arrow in this
diagram is a first-class, inspectable part of the definition — in Go
code, in JSON, and in the visual editor, identically.

### 3.1 Node definition

```go
type NodeDef struct {
    Type     string        // "http.route", "logic.if", "page.render", ...
    Name     string        // unique in workflow: "Charge card"
    Config   map[string]any // validated against the node's schema
    Inputs   []Port        // typed: name + data type
    Outputs  []Port        // e.g. main / true / false / error
    Credential string      // optional named secret reference
}
```

Built-in nodes are registered in a **node registry** with a JSON schema
for their config. That one registry powers: Go builder validation,
workflow JSON validation, the visual editor's palette and config forms,
and OpenAPI/docs generation. Custom nodes register the same way:

```go
vayu.RegisterNode("mycompany.score", vayu.NodeSpec{
    Inputs:  []vayu.Port{{Name: "main", Type: vayu.TypeJSON}},
    Outputs: []vayu.Port{{Name: "main"}, {Name: "error"}},
    Config:  schema(...),
    Run: func(ctx *vayu.NodeCtx, in *vayu.Message) error { ... },
})
```

### 3.2 Edge definition

```go
type EdgeDef struct {
    From      string // "Charge card"        (node name)
    FromPort  string // "main" | "true" | "false" | "error" | ...
    To        string // "Send email"
    Condition string // optional expression, §6 — edge taken only if true
    Label     string // shown in editor: "paid", "over limit", ...
}
```

Edge kinds:
- **Data edge** (normal): carries the message to the next node.
- **Conditional edge**: carries it only if the expression is true.
- **Error edge**: taken when the source node fails (its `error` port).
- **Compensation edge**: runs undo logic if a later step fails (saga).
- **Finally edge**: runs regardless of success/failure (cleanup, audit).

### 3.3 Workflow definition — Go and JSON are equivalent

```go
app.Flow("create-order").
    On(app.Post("/orders")).              // trigger
    Then(vayu.Auth()).                    // node
    Then(vayu.Validate(orderSchema)).     // node
    If("{{ $json.total > 0 }}",          // condition node
        vayu.Then(chargeCard),           //   true branch
        vayu.Else(respond400),           //   false branch
    ).
    Parallel(sendEmail, updateStock).     // fan-out
    Join(vayu.AllMustSucceed).            // fan-in / merge
    Respond(201, orderJSON)               // response node
```

```json
{
  "name": "create-order",
  "triggers": [{ "type": "http.route", "method": "POST", "path": "/orders" }],
  "nodes": [
    { "name": "Auth",     "type": "auth.require" },
    { "name": "Validate", "type": "data.validate", "config": { "schema": "order" } },
    { "name": "Total>0",  "type": "logic.if",
      "config": { "condition": "{{ $json.total > 0 }}" } },
    { "name": "Charge",   "type": "api.httpCall", "credential": "stripe" },
    { "name": "Email",    "type": "custom.sendEmail" },
    { "name": "Respond",  "type": "http.respond", "config": { "status": 201 } }
  ],
  "edges": [
    { "from": "Auth",     "port": "main",  "to": "Validate" },
    { "from": "Auth",     "port": "error", "to": "Respond", "label": "401" },
    { "from": "Validate", "port": "main",  "to": "Total>0" },
    { "from": "Total>0",  "port": "true",  "to": "Charge" },
    { "from": "Total>0",  "port": "false", "to": "Respond", "label": "400" },
    { "from": "Charge",   "port": "main",  "to": "Email" },
    { "from": "Email",    "port": "main",  "to": "Respond" }
  ],
  "settings": { "timeout": "10s", "concurrency": 200, "durable": false }
}
```

The Go builder *generates* this graph; the JSON *is* this graph; the
visual editor *draws* this graph. One model, three surfaces.

---

## 4. Triggers — everything that can start a workflow

| Trigger | Starts when | Typical use |
|---|---|---|
| `http.route` | HTTP request matches method+path (any method incl. QUERY/CONNECT/EXCHANGE/custom, any protocol H1/H2/H3) | APIs, pages |
| `http.webhook` | Request hits webhook URL; signature verified (HMAC) before start | Stripe/GitHub callbacks |
| `page.route` | Browser navigation (GET page, form POST) | Server-rendered pages (§8) |
| `ws.message` | WebSocket connects / message arrives on a channel | Chat, realtime |
| `sse.subscribe` | Client subscribes to an event stream | Live feeds |
| `schedule.cron` | Cron expression fires | Reports, cleanup |
| `schedule.interval` | Every N seconds/minutes | Polling, sync |
| `event.emit` | Another workflow/node emits a named event | Decoupled flows |
| `queue.message` | Message arrives on internal queue/topic | Background jobs |
| `tcp.connection` / `udp.datagram` | Raw socket activity | Custom protocols |
| `subflow` | Another workflow calls this one as a node | Reuse |
| `manual` | Management API / editor "Test run" | Debugging |
| `system.startup` / `system.shutdown` | Server lifecycle | Warmup, drain tasks |

Trigger rules:
- A workflow may have **multiple triggers** (e.g. cron + manual).
- Each trigger has **concurrency policy** (max parallel executions,
  queue-or-reject when full), **deduplication** (idempotency key from
  header/body — duplicate webhook deliveries execute once), and
  **activation lifecycle**: workflows are versioned; deploying v2 does
  not disturb executions already running on v1.
- HTTP triggers are compiled into the router match graph (§11), so a
  workflow endpoint routes at exactly the same speed as a plain route.

---

## 5. Node catalogue

Core nodes ship in the zero-dependency binary. Integration nodes that
would need a driver (a specific database, email provider) are
**interfaces**: you register your implementation as a custom node, the
engine treats it identically. The core never imports your dependencies.

**Logic / flow**
`logic.if` (true/false ports) · `logic.switch` (N case ports) ·
`logic.merge` (wait-all / wait-any / first-wins) · `logic.forEach`
(iterate items, bounded, optional parallel width) · `logic.loop`
(bounded, exit condition) · `logic.splitInBatches` ·
`logic.wait` (delay, or wait-for-webhook resume token) ·
`logic.stop` · `logic.respondEarly` (reply now, keep working) ·
`flow.subflow` (call another workflow)

**Data**
`data.set` (set/map fields) · `data.transform` (expression mapping) ·
`data.filter` · `data.sort` · `data.aggregate` (sum/group/count) ·
`data.validate` (schema: types, required, ranges, formats) ·
`data.parseJSON` / `data.toJSON` · `data.parseForm` ·
`data.parseMultipart` (uploads, streamed to disk/arena) ·
`data.template` (string templating) · `data.code` (your Go func —
the escape hatch, always available)

**API / integration**
`api.httpCall` (own HTTP client: auth via credential, pagination
looping, retry by method semantics) · `api.graphql` ·
`api.grpcCall` · `api.webhookRespond` · `store.kvGet/kvSet` ·
`cache.get/cache.set` (method-aware) · `queue.publish` ·
`event.emit` · `file.read/file.write` · custom nodes (DB, email, SMS,
AI, anything)

**Auth / security**
`auth.require` (JWT / API key / session cookie) · `auth.authorize`
(role/permission check) · `auth.rateLimit` (per IP/user/route token
bucket) · `auth.sign` / `auth.verify` · `security.cors` ·
`security.headers`

**Resilience**
`resilience.retry` (backoff+jitter, compiler-checked against method
idempotency) · `resilience.timeout` · `resilience.circuitBreaker` ·
`resilience.fallback` · `resilience.bulkhead` (concurrency cap) ·
`resilience.idempotency` (key store, replay-safe) ·
`resilience.lock` (per-key mutex across executions) ·
`resilience.compensate` (saga undo registration)

**Page / UI** (§8)
`page.render` (layout + components) · `page.partial` (fragment) ·
`page.redirect` · `page.static` (file/asset, sendfile) ·
`page.stream` (streaming HTML, flush head first) ·
`session.get/set` · `page.flash` · `sse.send` · `ws.send` ·
`ws.broadcast`

**Response / utility**
`http.respond` (status/headers/body) · `http.respondJSON` ·
`http.respondFile` · `util.log` · `util.metric` · `util.trace` ·
`util.setVar` · `util.noop`

---

## 6. Branching and conditions

Three ways to branch, simplest first:

1. **Condition node** (`logic.if` / `logic.switch`): one expression,
   `true`/`false` (or per-case) output ports, edges from each port.
2. **Conditional edge**: any edge may carry a condition; the message
   flows only if it evaluates true. Several conditional edges from one
   port = multi-way branch without a switch node.
3. **Error/finally edges**: failure and cleanup branching (§3.2).

**Expression language** — deliberately small, safe, and compiled:
no arbitrary code, no function calls outside a whitelist, evaluated in
nanoseconds from precompiled bytecode, impossible to loop or allocate
unboundedly.

```
{{ $json.user.age >= 18 && $json.country == "NP" }}
{{ $headers["x-plan"] == "pro" || $vars.isAdmin }}
{{ len($json.items) > 0 && $json.total <= $vars.creditLimit }}
{{ $node["Charge"].output.status == "succeeded" }}
{{ $method == "QUERY" }}        {{ $protocol == "http3" }}
```

Available data: `$json` (current message body), `$headers`, `$params`
(route params), `$query`, `$vars` (workflow variables), `$node["Name"]`
(any previous node's output), `$env` (allow-listed env vars),
`$execution` (id, started-at), `$method`, `$protocol`, `$auth`
(claims). Operators: comparison, boolean, arithmetic, `in`, `contains`,
`startsWith`, `matches` (precompiled regex), ternary. Type errors are
caught at compile/deploy time where types are known.

**Loops without cycles:** the graph itself is acyclic (validated).
Repetition lives inside `logic.forEach` / `logic.loop` nodes with
mandatory bounds (max iterations, max duration). This keeps scheduling
provable, traces readable, and runaway workflows impossible — the same
choice n8n makes with SplitInBatches/Loop nodes.

**Merge semantics** (`logic.merge`): `waitAll` (join parallel branches,
combine outputs by node name), `waitAny` (first branch to arrive
continues), `firstSuccess` (race with fallback), `append` (concatenate
item lists), `zip` (pair items by index), `byKey` (join on a field).

---

## 7. Data model — what flows on edges

```go
type Message struct {
    Headers  Headers        // spans into arena, zero-copy
    Params   Params         // route captures
    Query    Query
    Body     Body           // JSON value / form / raw bytes / stream
    Auth     *Claims
    Vars     Vars           // workflow variables (typed slots)
    Binary   []BinaryRef    // files/uploads by reference, never copied
    Meta     Meta           // execution id, node trace context
}
```

- Fan-out (one port → many edges) shares the message by reference with
  copy-on-write: branches that don't mutate pay nothing.
- Each node's output is retained in its slot, addressable later as
  `$node["Name"].output` — the n8n behaviour developers expect.
- Binary data (uploads, files) travels as references into arena/disk,
  never as copied byte slices through every node.
- In compiled plans, message fields live in **preallocated typed
  slots**; a typical API workflow executes with zero allocations.

---

## 8. Page rendering architecture

Pages are workflows whose trigger is `page.route` and whose final node
is `page.render`. That means data fetching, auth branching, caching,
and A/B tests are just nodes/edges before the render node:

```
GET /products/:id
  → cache.get ──hit──► page.render (cached fragment) ──► Respond
        │ miss
        ▼
  Parallel(fetchProduct, fetchReviews, fetchRecommendations)
        → Join → If($auth.isAdmin, adminExtras, nothing)
        → page.render(layout="main", template="product")
        → cache.set (TTL 60s, tag=product:ID) → Respond (streamed)
```

Page engine specifics:
- **Templates compiled at startup** to Go code (via `vayu build`) or
  bytecode: layouts, components/partials as reusable units, loops and
  conditionals in template, **auto-escaping on** (XSS-safe by default,
  explicit `|safe` opt-out), CSP nonce injection.
- **Streaming SSR:** head + layout flush immediately, slow components
  stream in as their data nodes complete — first byte in milliseconds
  even when one data source is slow.
- **Fragment caching:** cache a component (e.g. nav, product card)
  independently, invalidated by tags/events from other workflows.
- **Forms:** POST trigger → validate node → branch: errors re-render
  the page with field errors + old input; success redirects
  (Post/Redirect/Get) with a flash message in session.
- **Static generation:** a schedule/event workflow renders pages ahead
  of time into the cache/store; requests serve the pre-rendered page
  (ISR-style revalidation by TTL or webhook).
- **Assets:** `page.static` serves files via sendfile/splice,
  fingerprinted URLs, immutable cache headers, range requests.
- **Realtime updates:** the same workflow can `sse.send` / `ws.send`
  partial HTML fragments to connected clients (htmx-style) — no
  separate realtime stack.

---

## 9. API architecture

**Building APIs:** an `http.route` trigger + nodes + `http.respondJSON`
is a REST endpoint. From the trigger + validate-node schema + response
schema, Vayu **generates OpenAPI** automatically — docs can never drift
from the implementation. Versioning by path/header/host is router
config. Content negotiation (JSON/XML/CSV) is a transform node branch.

**Calling APIs:** `api.httpCall` node with credential reference, auth
injection (bearer/basic/API-key/OAuth2 client-credentials), automatic
pagination (follow `next` links / cursor / offset until done, bounded),
and retries governed by method semantics (§12) — safe to retry QUERY/
PUT/DELETE/EXCHANGE(idempotent), never blindly retries POST.

**Webhooks in:** `http.webhook` trigger verifies HMAC signature,
deduplicates by delivery ID, responds `200` immediately
(`respondEarly`) and processes in the background if configured.
**Webhooks out:** `event.emit` / `api.httpCall` with signing, retry
schedule, and dead-letter after max attempts.

**Management API** (separate admin listener, authenticated, audited):
```
GET/POST   /admin/workflows            list / create
GET/PUT    /admin/workflows/:id        read / update (new version)
POST       /admin/workflows/:id/deploy activate a version
POST       /admin/workflows/:id/test   test run with pinned input
GET        /admin/executions           history (filter by workflow/status)
GET        /admin/executions/:id       per-node trace, inputs/outputs
POST       /admin/executions/:id/replay re-run with same input
GET        /admin/nodes                node registry + schemas
GET        /metrics  /healthz  /readyz observability
```

---

## 10. Compiler — from graph to flat plan

On startup/deploy, every workflow passes through:

1. **Validate:** graph is acyclic (outside loop nodes), every node
   reachable, ports exist, port types compatible, conditions compile,
   retry nodes legal for the trigger method's semantics, bounds set
   (timeout, max steps, loop limits), credentials exist.
   Errors are reported against node/edge names, editor-friendly.
2. **Optimize:** inline trivial nodes (set/transform) into neighbours,
   eliminate dead branches, fuse sequential transforms, precompute
   static response bytes, resolve `$node[...]` references to slot IDs.
3. **Schedule:** topological levels; each step gets a dependency
   bitmask. Steps in one level with no inter-dependencies are the
   parallel set.
4. **Emit plan:** flat `[]Step` array + slot layout + compiled
   condition bytecode + router entries for HTTP triggers.

```go
type Step struct {
    Node     NodeFunc // direct func value — no interface dispatch
    Deps     uint64   // dependency bitmask
    OnError  int16    // error-edge step index, -1 = fail execution
    Finally  int16    // finally-edge step index
    Timeout  int32    // ms
    Slot     uint8    // output data slot
    Parallel bool     // member of a parallel level
}
```

---

## 11. Router engine (recap, integrated with triggers)

- Tier 0 perfect hash on (method, host, path) for static routes;
  Tier 1 compiled segment DFA for params/constraints/wildcards;
  Tier 2 predicates (header/query/content-type/protocol/cert) only
  when registered.
- Deterministic priority, span captures, typed params, host/subdomain
  routing, groups, named routes + reverse URLs, correct 404/405 with
  `Allow` from the method bitmask, conflict detection at compile time.
- HTTP workflow triggers compile into this same match graph — workflow
  endpoints route at plain-route speed.

## 12. Methods and protocols (recap)

Method registry with semantics (safe/idempotent/cacheable/body):
pre-registered GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT
**QUERY** (safe+idempotent with body, cache key includes body hash),
WebDAV family, and **EXCHANGE**/any custom method registered in one
line with its semantics, then routed/cached/retried/`Allow`-listed
exactly like GET. CONNECT handles authority-form tunnelling and
Extended CONNECT for WS/WebTransport over H2/H3.

Protocols by config on shared ports: TCP :443 = H1+H2+WS+SSE+gRPC,
UDP :443 = H3/QUIC (Alt-Svc upgrade), plus raw TCP/UDP listeners.
All codecs hand-written, zero dependencies; QUIC TLS via stdlib
`crypto/tls` QUIC API; AES-GCM suites only (ChaCha is x/crypto).

---

## 13. Runtime scheduler and execution lifecycle

```
queued → running → (waiting: delay / webhook-resume / lock) → succeeded
                 ↘ failed (error edge exhausted) / cancelled / timed-out
```

```go
func (cell *Cell) execute(p *Plan, exec *Execution) error {
    var done uint64
    for done != p.AllMask {
        ready := p.readySteps(done)            // deps satisfied
        for _, s := range ready {              // parallel level
            if s.Blocking { cell.offload(s, exec) }   // worker pool
            else          { runStep(s, exec) }        // cooperative, on-cell
        }
        cell.awaitLevel()                      // join
        if exec.Cancelled() { runCompensations(exec); return ErrCancelled }
        if exec.DeadlineExceeded() { return ErrTimeout }
    }
    return nil
}
```

- **Cooperative on-cell** execution for non-blocking nodes (the common
  case — no goroutine per execution); blocking/custom nodes offload to
  a bounded worker pool so a slow node never stalls a cell.
- **Waiting nodes** (delay, wait-for-webhook) park the execution —
  state serialized to the journal if durable — and free all resources
  until resumed by timer or resume-token request.
- **Durable workflows** (opt-in): append-only WAL journal records each
  completed step; crash → restart → resume from last completed step.
  Combined with idempotency nodes, side effects are not repeated.
- **Backpressure:** bounded trigger queues + adaptive concurrency
  limit; overload sheds `503 + Retry-After` instead of collapsing.
- **Cancellation:** client disconnect / deadline cancels the execution
  context; compensation edges run for completed side-effecting steps.

---

## 14. State, credentials, security

- **State:** in-memory KV/cache per cell with cross-cell replication
  for shared keys; durable store behind an interface (own WAL file
  store built in; your DB via custom node). Execution history in a
  bounded ring + optional persistent store.
- **Credentials:** named, encrypted at rest (stdlib AES-GCM, key from
  env/KMS interface), referenced by name in workflows, injected into
  nodes at runtime, **never** present in workflow JSON, logs, or
  traces (auto-redaction by credential field marking).
- **Sandboxing:** expressions cannot call code; workflow JSON can only
  reference registered nodes; `api.httpCall` has SSRF guards (private
  IP ranges blocked by default, allow-list per credential); templates
  auto-escape; per-workflow resource bounds (steps, time, memory,
  parallel width) enforced by the scheduler.
- **Transport security:** TLS 1.3, ALPN, SNI multi-cert, mTLS,
  HSTS/security headers node, strict parsers (smuggling, HPACK/QPACK
  bombs, H2 floods, QUIC amplification) — all fuzzed in CI.

---

## 15. Observability and visual editor

- **Execution trace** per run: every node with start/duration/status,
  input/output (redacted), branch taken, retries — n8n-style execution
  view, stored in a ring buffer, exportable as OpenTelemetry spans.
- **Metrics:** per workflow/route/protocol/node latency histograms,
  error rates, queue depths, cell utilization; Prometheus text format
  from own code, no dependency.
- **Visual editor** (admin UI, later phase): canvas rendering nodes/
  edges from the same JSON model, palette generated from the node
  registry schemas, drag-to-connect ports, condition editor with
  autocomplete over `$json` fields, test run with pinned data,
  execution overlay showing the path taken. The editor is a client of
  the Management API — nothing it does is unavailable via API/JSON.

---

## 16. Complete worked examples

### 16.1 API workflow — checkout with branching and compensation

```
POST /checkout
 → Auth ──error──► 401
 → Validate ──error──► 422 (field errors)
 → If({{ $json.total >= 10000 }}) ──true──► FraudCheck ──error──► 403
        │ false                                  │ ok
        └──────────────────┬─────────────────────┘
 → Parallel(ReserveStock, ChargeCard) ──any error──► Compensate
 → Join(waitAll)                                 (release stock /
 → EmitEvent("order.placed")                      refund card)
 → Respond 201
```
A second workflow triggered by `event: order.placed` sends email,
updates analytics, and calls the warehouse webhook — decoupled,
retried independently, visible as its own executions.

### 16.2 Page workflow — product page

§8 diagram: cache branch, parallel data fetch, admin-only branch,
streamed render, fragment cache with tag invalidation by an
`event: product.updated` workflow.

### 16.3 Automation workflow — scheduled report

```
schedule.cron "0 9 * * 1"  (Mondays 09:00)
 → api.httpCall (sales API, paginated, credential: sales-api)
 → data.aggregate (group by region, sum)
 → If({{ $json.total < $vars.target }})
      true  → custom.sendAlert (Slack) 
      false → data.template (report) → custom.sendEmail
 → util.log
```
No HTTP request involved — same engine, different trigger.

---

## 17. Package layout (single module, zero requires)

```
vayu/                  App, Ctx, Config, Route/Pipeline/Flow builders
  cmd/vayu/           codegen: dispatch tables, template compilation
  workflow/           graph model, compiler, scheduler, journal
  workflow/nodes/     built-in node library (§5)
  workflow/expr/      condition expression compiler + evaluator
  router/             match graph compiler + matcher, method registry
  page/               template compiler, components, fragment cache
  api/                OpenAPI generation, management API
  internal/cell/      reactors: io_uring / epoll / kqueue
  internal/arena/     mmap arenas, slabs, buffer pools
  internal/h1|h2|h3|quic|ws/   protocol state machines
  middleware/         classic middleware (also exposed as nodes)
examples/             api, pages, chat, automation, tcp/udp
bench/                reproducible benchmarks vs Fiber/Gin/Echo/stdlib
```

## 18. Build sequence

1. **Core + router + pipeline:** cells, reactors, arenas, H1, match
   graph, all methods, Level 1/2 API. Benchmark vs Fiber.
2. **Workflow engine:** graph model, compiler, scheduler, node library
   (logic/data/auth/resilience), conditions, JSON import/export,
   execution traces. WS/SSE/TCP/UDP.
3. **Page engine + API engine:** templates/components/streaming/cache,
   OpenAPI, management API. HTTP/2 + gRPC. Durable workflows.
4. **HTTP/3/QUIC**, visual editor, ACME, Windows IOCP.

Each phase: benchmarked, fuzzed, property-tested (generated route
sets and workflow graphs checked against a slow reference engine).

## 19. v7.0.0 Exchange Kernel (implemented)

The audit of v6.6.0 against the protocol-agnostic architecture
found the HTTP-family kernel strong but MQTT/CoAP/TCP/UDP living
beside it, capability/ordering validation present but unwired,
registries global and mutable, and the lite build stripping
nothing. v7.0.0 implements P0+P1+P2:

- **Kernel subpackage** (`kernel/`): canonical `Exchange`,
  `Principal`, `Capability`, canonical error mapping
  (HTTP status -> gRPC/CoAP/MQTT codes). Depends on nothing in
  vayu; adapters/plugins import it without cycles.
- **Codecs and stores extracted** (`codecs/`, `stores/`) with
  root aliases keeping the public surface stable. Codec registry
  is concurrent-safe, frozen while serving, and gained CBOR +
  opaque protobuf + streaming codec interface.
- **One pipeline for every protocol**: MQTT publishes
  (`app.MQTTTopic`) and CoAP requests (`app.CoAP` +
  `app.ServeCoAPApp`) dispatch through router/middleware/auth
  with principal and typed extensions (`mqtt.qos`, `coap.token`).
  `app.DispatchExchange` is the custom-adapter SDK;
  `Client.DoExchange` is its outbound mirror.
- **Startup gate**: `Listen`/`Start`/TLS/HTTP3/MQTT/CoAP entry
  points validate middleware ordering (`UseNamed` +
  `RegisterMiddlewareMeta`), plugin manifest compatibility, and
  route capability requirements (`Route.Require`) against enabled
  protocols (union semantics), start extensions, then freeze all
  registries. `Shutdown` stops extensions and unfreezes, so .env
  reload restarts cleanly. `app.ValidateArchitecture()` runs the
  checks early in tests/CI.
- **Adaptive execution**: routes marked `.Blocking()` or
  `.Streaming()` are promoted off the epoll event loop onto their
  own goroutine; simple handlers stay inline. `.Streaming()`
  also enables per-route streaming request body without the
  global `StreamRequestBody` switch.
- **Ctx composed** of Exchange/Request/Response/Stream/Session/
  Route sub-interfaces; full method set unchanged.
- **Lite build actually strips**: `-tags vayu_lite` compiles out
  HTTP/3+QUIC+QPACK, the MQTT broker and the CoAP server
  (entry points remain and return `ErrLiteProtocol`).
- **Protocols bitmask** completed: GRPC/MQTT/CoAP/DoH/
  WebTransport bits added.

Honest remaining limits (unchanged from v6.x unless noted):
root package still contains most adapters (kernel/codecs/stores/
middlewares/json are extracted; a full physical split of every
adapter into subpackages would break the public API further and
is not claimed), H3 early dispatch, CoAP DTLS plugin-only,
io_uring multishot + external H3 interop need real hardware,
MQTT persistent sessions/MQTT5 not included, WebTransport
in-memory only.

## 20. v7.1.0 limits pass (implemented)

- **Adapters extracted further**: MQTT and CoAP moved to
  `protocols/mqtt` and `protocols/coap` subpackages, DTLS to
  `protocols/dtls`; root aliases keep the public surface. HTTP
  adapters remain in the root package because they dispatch
  through the pooled `ctx` internals — that last split is still
  not claimed.
- **MQTT 5 + persistent sessions**: properties parsed/skipped,
  reason codes, assigned client ID; clean-session=false keeps
  subscriptions and queues offline QoS 1/2 (cap 1000/session).
- **CoAP DTLS**: DTLS 1.2 PSK (AES-128-GCM-SHA256 /
  AES-256-GCM) implemented from scratch in `protocols/dtls`,
  server + client, HelloVerifyRequest cookie, replay window.
  `ServeCoAPDTLSPSK` / `app.ServeCoAPDTLSAddr`. Certificate DTLS
  remains plugin-only. Verified with own client/server over an
  in-memory pipe; OpenSSL interop script in
  `examples/protocols/interop.sh` (sandbox blocks UDP sendto).
- **H3 early dispatch**: streaming routes dispatch on HEADERS,
  DATA frames feed BodyReader as they arrive.
- **WebTransport wire**: extended CONNECT + QUIC DATAGRAM
  routing by quarter-stream-id, ENABLE_CONNECT_PROTOCOL /
  WT_MAX_SESSIONS / H3_DATAGRAM settings advertised. Capsule
  protocol and WT streams beyond datagrams are not claimed.
- **io_uring multishot accept**: IORING_ACCEPT_MULTISHOT with
  F_MORE handling and automatic one-shot fallback on old
  kernels. Runtime validation needs real Linux hardware
  (sandbox EPERM); interop script provided.
