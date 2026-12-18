# Example: automation

Workflow automation + editor

## Run
```bash
cd examples/automation
go run .
```

## Test (curl)
```bash
./test.sh
```

## UI
Open `http://localhost:8086/`. The **Graph workflows** panel lists every workflow in
`workflows/*.bcl`, draws its node graph, runs it with an editable sample input, shows
the response, the per-node trace (nodes turn green/red from the real execution) and
whether the result matches the workflow's `expect`. **Run all & verify** runs all 17
(auto-sending the approval signal) and reports `17/17`. The visual editor is at `/admin/ui`.

Each BCL workflow carries its UI metadata next to the graph:
`title`, `description`, `sample { ... }` (input), `expect "..."` (substring of the
response) and optional `ui { signal_prefix ... unique_field ... }`. Catalog: `GET /api/workflows`;
traces: `GET /api/executions?workflow=<name>`.

## Visual editor (`/admin/ui`)
A full graph builder: server-driven node palette (drag & drop or click), drag from a node's port to connect, per-node/edge inspector (join, exclusive edges, retry, timeout, `run_if`, `once`, `always_run`, input mapping, pinned output), loop-body grouping, live validation, **Save** (live immediately), test runs with per-node trace overlays, a **Data at this node** panel (what flowed in/out of each step), variable lineage, execution history/replay and secrets.

## Data & context flow
See `workflows/data-flow.bcl` and the **Data & context flow** entry in the UI: `$prev`, `$node.<n>.output`, `$self`, `$execution`, `$lineage`, input mapping, `run_if`, pinned output, and an `always_run` cleanup. Details in `docs/API.md`.

## Tests
```bash
go test ./...                 # catalog-driven: runs every workflow + UI + executions
go run . &                    # or: ADDR=:8187 go run . &
./test.sh                     # curl smoke (BASE=http://127.0.0.1:8187 ./test.sh for another port)
```

## Graph workflows (`workflows/*.bcl`)
Each file is a BCL workflow (`workflow` / `trigger` / `node` / `edge` blocks, parsed by `bclflow.go`) mounted at `POST /api/wf/<name>`:

| File | Demonstrates |
|---|---|
| `iterator-parallel` | `logic.iterator` (parallel, concurrency 3), collect results, `done` port |
| `iterator-batches` | iterator with `batch_size` over `data.range` |
| `iterator-nested` | nested iterators + `data.flatten` |
| `while-loop`, `repeat` | `logic.while` (with `max_iterations`), `logic.repeat` |
| `fan-out-fan-in` | `logic.fanOut` broadcast, `logic.merge` fan-in |
| `join-all-dead-path` | `join: all` with an untaken branch (dead-path elimination) |
| `quorum-join` | `join: n`, `join_count: 2` |
| `switch-router` | `logic.switch` with `cases`, `when` conditions, default port |
| `exclusive-gateway` | `edge_mode: first`, edge `priority`, `default` edge |
| `retry-and-error-port` | node `retry`/`retry_delay_ms`/`retry_backoff`, `error` port |
| `continue-on-error` | `on_error: continue`, `logic.error` |
| `stop-early` | `logic.stop` |
| `approval-wait` | `logic.waitEvent` + `POST /api/signal/:key` (`app.SignalWorkflow`), `timeout` port |
| `dedupe` | `logic.dedupe` idempotency |
| `data-pipeline` | `data.range/limit/reverse/zip/omit` |
| `sub-workflow-call` | `workflow.call` with input mapping |

Example (`workflows/exclusive-gateway.bcl`, abridged):
```bcl
workflow "exclusive-gateway" {
  trigger "http.route" { method "POST" path "/api/wf/exclusive-gateway" }

  node "tier" {
    type "util.noop"
    edge_mode "first"
  }
  node "gold" {
    type "data.set"
    config { tier "gold" }
  }

  edge "tier-gold"   { from "tier" to "gold" condition "{{ $json.score > 90 }}" priority 1 }
  edge "tier-bronze" { from "tier" to "bronze" default true }
}
```

```bash
curl -XPOST localhost:8086/api/wf/iterator-parallel -d '{}'
curl -XPOST localhost:8086/api/wf/approval-wait -d '{"id":"42"}' &   # suspends
curl -XPOST localhost:8086/api/signal/approval-42 -d '{"ok":true}'    # resumes
```
