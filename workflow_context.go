package vayu

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/json"
)

// Data and context flow for JSON workflows.
//
// Every node executes in a node-scoped context (a view of the run context
// that shares variables/outputs but knows which node it is). That gives:
//
//   - exact write attribution: each variable a node sets is recorded as that
//     node's output, even when branches run in parallel;
//   - lineage: $lineage.<var> says which node (and loop path) produced it;
//   - context roots for expressions:
//     $self        this node: name, type, attempt, path, config, inputs
//     $prev        the upstream node(s) that fed this step (node, nodes,
//     port, output, plus one key per upstream node name)
//     $node.<n>    any executed node: port, status, output, data, error
//     $loop        index, count, item, path of the enclosing loop
//     $execution   id, workflow, started_at, step (sequence number)
//     $workflow    name, version, variables
//     $input       the trigger payload ($json alias)
//     $lineage     variable -> {node, path, step, at}

// nodeRec is the per-node-execution record behind $self/$prev/$loop.
type nodeRec struct {
	name, typ, path string
	attempt         int
	seq             int64
	index, count    int // loop iteration (count 0 = not in a loop)
	item            any
	from            []string
	prev            map[string]any
	cfg             map[string]any
	inputs          map[string]any

	mu     sync.Mutex
	writes map[string]any
}

func (r *nodeRec) note(k string, v any) {
	r.mu.Lock()
	if r.writes == nil {
		r.writes = map[string]any{}
	}
	r.writes[k] = v
	r.mu.Unlock()
}

func (r *nodeRec) takeWrites() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	w := r.writes
	r.writes = nil
	return w
}

func (r *nodeRec) snapshotWrites() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]any, len(r.writes))
	for k, v := range r.writes {
		out[k] = v
	}
	return out
}

// lineageStore tracks which node produced each variable. It is shared by a
// run and all of its loop forks.
type lineageStore struct {
	mu sync.Mutex
	m  map[string]map[string]any
}

func newLineage() *lineageStore { return &lineageStore{m: map[string]map[string]any{}} }

func (l *lineageStore) set(key, node, path string, seq int64) {
	l.mu.Lock()
	l.m[key] = map[string]any{"node": node, "path": path, "step": float64(seq), "at": time.Now().UTC().Format(time.RFC3339Nano)}
	l.mu.Unlock()
}

func (l *lineageStore) snapshot() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]any, len(l.m))
	for k, v := range l.m {
		out[k] = v
	}
	return out
}

func (l *lineageStore) nodes() map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]string, len(l.m))
	for k, v := range l.m {
		out[k], _ = v["node"].(string)
	}
	return out
}

// contextRoot resolves the workflow-context expression roots. Called from the
// expression evaluator with c.stateMu held.
func (c *ctx) contextRoot(root string) (any, bool) {
	r := c.nrec
	switch root {
	case "$self":
		if r == nil {
			return nil, true
		}
		return map[string]any{"name": r.name, "type": r.typ, "attempt": float64(r.attempt), "path": r.path,
			"step": float64(r.seq), "config": r.cfg, "inputs": r.inputs}, true
	case "$prev":
		if r == nil {
			return nil, true
		}
		return r.prev, true
	case "$loop":
		if r == nil {
			return c.locals["item"], true
		}
		return map[string]any{"index": float64(r.index), "count": float64(r.count), "item": r.item, "path": r.path}, true
	case "$execution":
		return c.locals["_exec"], true
	case "$workflow":
		return c.locals["_workflow"], true
	case "$input":
		if c.jsonOK {
			return c.jsonData, true
		}
		return c.JSONData(), true
	case "$lineage":
		if l, ok := c.locals["_lineage"].(*lineageStore); ok {
			return l.snapshot(), true
		}
		return nil, true
	}
	return nil, false
}

// ---- trace data helpers ----

const traceClipBytes = 2048

// clipValue keeps trace payloads small: large values become a preview string.
func clipValue(v any) any {
	switch t := v.(type) {
	case nil, bool, float64, int, int64:
		return v
	case string:
		if len(t) > traceClipBytes {
			return fmt.Sprintf("%s… (%d bytes)", t[:traceClipBytes], len(t))
		}
		return t
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("<%T>", v)
	}
	if len(b) > traceClipBytes {
		return fmt.Sprintf("%s… (%d bytes)", b[:traceClipBytes], len(b))
	}
	var out any
	if json.Unmarshal(b, &out) == nil {
		return out
	}
	return string(b)
}

var secretKeyParts = []string{"password", "passwd", "secret", "token", "authorization", "api_key", "apikey", "credential", "private_key"}

func isSecretKey(k string) bool {
	l := strings.ToLower(k)
	for _, p := range secretKeyParts {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// redactMapValues keeps keys, replaces every value (Kavach trace
// redaction when workflow security is configured).
func redactMapValues(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k := range m {
		out[k] = "***"
	}
	return out
}

func redactTraceValues(from []string) map[string]any {
	if len(from) == 0 {
		return nil
	}
	out := make(map[string]any, len(from))
	for _, f := range from {
		out[f] = "***"
	}
	return out
}

// deepRedact redacts secret-keyed values at any nesting depth and
// masks credential-looking strings, for traces and journals.
func deepRedact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isSecretKey(k) {
				out[k] = "***"
			} else {
				out[k] = deepRedact(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = deepRedact(val)
		}
		return out
	case string:
		return RedactSecrets(t)
	default:
		return v
	}
}

// clipMap prepares a map for traces: bounded size, secrets redacted
// (deep: nested secret keys and credential-looking strings).
func clipMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(m))
	for i, k := range keys {
		if i >= 60 {
			out["…"] = fmt.Sprintf("%d more", len(keys)-60)
			break
		}
		if isSecretKey(k) {
			out[k] = "***"
			continue
		}
		out[k] = clipValue(deepRedact(m[k]))
	}
	return out
}

// ---- node-scoped context ----

type respState struct {
	status      int
	contentType string
	body        []byte
	bodyStr     string
	jsonBuf     []byte
	jb          *JSONBuilder
	written     bool
}

func sameBytes(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// nodeCtx returns a node-scoped view of the run context plus a function that
// merges any response written through it back into the run context.
func (sc *wfScope) nodeCtx(rec *nodeRec) (*ctx, func()) {
	sh := sc.sh
	sh.respMu.Lock()
	nc := *sc.c
	base := respState{sc.c.status, sc.c.contentType, sc.c.respBody, sc.c.bodyStr, sc.c.jsonBuf, sc.c.jsonBuilder, sc.c.written}
	sh.respMu.Unlock()
	nc.nrec = rec
	nc.flowPort = "main"
	merge := func() {
		sh.respMu.Lock()
		defer sh.respMu.Unlock()
		c := sc.c
		if nc.status != base.status {
			c.status = nc.status
		}
		if nc.contentType != base.contentType {
			c.contentType = nc.contentType
		}
		if !sameBytes(nc.respBody, base.body) {
			c.respBody = nc.respBody
		}
		if nc.bodyStr != base.bodyStr {
			c.bodyStr = nc.bodyStr
		}
		if !sameBytes(nc.jsonBuf, base.jsonBuf) {
			c.jsonBuf = nc.jsonBuf
		}
		if nc.jsonBuilder != base.jb {
			c.jsonBuilder = nc.jsonBuilder
		}
		if nc.written != base.written {
			c.written = nc.written
		}
	}
	return &nc, merge
}
