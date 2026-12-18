package vayu

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// Flow-control and data-shaping nodes for the graph scheduler
// (see workflow_engine.go for topology semantics).
//
//	logic.iterator   body sub-graph per item/batch (sequential|parallel)
//	logic.while      repeat body while condition holds (do_while supported)
//	logic.repeat     repeat body N times
//	logic.fanOut     explicit broadcast marker (fan-out is implicit on edges)
//	logic.merge      fan-in collector (also logic.fanIn): mode all|any, count
//	logic.switch     with "cases" + "default": multi-way routing (mode "all"
//	                 fires every matching case)
//	logic.stop       end the run successfully
//	logic.error      fail the run (routed to error edges if present)
//	logic.wait       sleep for ms / seconds / until RFC3339
//	logic.waitEvent  suspend until app.SignalWorkflow(key, data) (approvals,
//	                 callbacks) with optional timeout port
//	logic.dedupe     "duplicate" port for keys seen within ttl_ms
//	workflow.call    isolated sub-workflow call with input mapping
//	data.range/limit/unique/flatten/groupBy/pick/omit/reverse/zip

func (a *App) flowNode(n NodeDef) (Handler, bool, error) {
	cfg := n.Config
	getStr := func(k string) string { s, _ := cfg[k].(string); return s }
	from, to := getStr("from"), getStr("to")
	list := func(c Ctx, name, def string) []any {
		if name == "" {
			name = def
		}
		l, _ := c.Var(name).([]any)
		return l
	}
	dflt := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	switch n.Type {
	case "logic.iterator", "logic.repeat":
		return func(c Ctx) error { return nil }, true, nil
	case "logic.while":
		if _, err := CompileCondition(getStr("condition")); err != nil {
			return nil, true, fmt.Errorf("vayu: node %q condition: %w", n.Name, err)
		}
		return func(c Ctx) error { return nil }, true, nil
	case "logic.fanOut", "logic.parallel":
		return func(c Ctx) error { return nil }, true, nil

	case "logic.merge", "logic.fanIn":
		mode := dflt(getStr("format"), "append") // append | object | concat
		to := dflt(to, "merged")
		srcCfg, _ := cfg["_sources"].([]string)
		if explicit, ok := cfg["sources"].([]any); ok {
			srcCfg = nil
			for _, s := range explicit {
				if str, ok := s.(string); ok {
					srcCfg = append(srcCfg, str)
				}
			}
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			var outList []any
			outObj := map[string]any{}
			for _, src := range srcCfg {
				entry, _ := cc.Output(src).(map[string]any)
				v, ok := entry["output"]
				if !ok || v == nil {
					continue
				}
				outObj[src] = v
				if l, isList := v.([]any); isList && mode == "concat" {
					outList = append(outList, l...)
				} else {
					outList = append(outList, v)
				}
			}
			if mode == "object" {
				c.Var(to, outObj)
			} else {
				c.Var(to, outList)
			}
			return nil
		}, true, nil

	case "logic.switch":
		cases, ok := cfg["cases"].([]any)
		if !ok {
			return nil, false, nil
		}
		on := getStr("on")
		def := dflt(getStr("default"), "default")
		all := getStr("mode") == "all"
		type sc struct {
			value any
			when  string
			port  string
		}
		var compiled []sc
		for _, raw := range cases {
			m, _ := raw.(map[string]any)
			cs := sc{value: m["value"], port: fmt.Sprint(m["port"])}
			cs.when, _ = m["when"].(string)
			if cs.when != "" {
				if _, err := CompileCondition(cs.when); err != nil {
					return nil, true, fmt.Errorf("vayu: node %q case condition: %w", n.Name, err)
				}
			}
			if m["port"] == nil {
				cs.port = fmt.Sprint(m["value"])
			}
			compiled = append(compiled, cs)
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			var val any
			if on != "" {
				v, err := EvalTemplate(cc, on)
				if err != nil {
					return err
				}
				val = v
			}
			var ports []string
			for _, cs := range compiled {
				match := false
				if cs.when != "" {
					ok, err := EvalCondition(cc, cs.when)
					if err != nil {
						return err
					}
					match = ok
				} else {
					match = fmt.Sprint(val) == fmt.Sprint(cs.value)
				}
				if match {
					ports = append(ports, cs.port)
					if !all {
						break
					}
				}
			}
			if len(ports) == 0 {
				ports = []string{def}
			}
			cc.flowPort = joinPorts(ports)
			return nil
		}, true, nil

	case "logic.stop":
		msg := getStr("message")
		return func(c Ctx) error { return stopSignal{msg} }, true, nil
	case "logic.error":
		msg := dflt(getStr("message"), "workflow error")
		status := cfgInt(cfg, "status", 500)
		return func(c Ctx) error {
			cc := c.(*ctx)
			m := msg
			if t, err := RenderTemplateString(cc, msg); err == nil {
				m = t
			}
			return Err(status, m)
		}, true, nil

	case "logic.wait":
		ms := cfgInt(cfg, "ms", 0) + cfgInt(cfg, "seconds", 0)*1000
		until := getStr("until")
		return func(c Ctx) error {
			d := time.Duration(ms) * time.Millisecond
			if until != "" {
				t, err := time.Parse(time.RFC3339, until)
				if err != nil {
					return err
				}
				d = time.Until(t)
			}
			if d <= 0 {
				return nil
			}
			select {
			case <-time.After(d):
				return nil
			case <-c.Context().Done():
				return c.Context().Err()
			}
		}, true, nil

	case "logic.waitEvent":
		key := getStr("key")
		timeout := time.Duration(cfgInt(cfg, "timeout_ms", 0)) * time.Millisecond
		failOnTimeout := getStr("on_timeout") == "error"
		to := dflt(to, "event")
		return func(c Ctx) error {
			cc := c.(*ctx)
			k, err := RenderTemplateString(cc.fork(), key)
			if err != nil {
				return err
			}
			hub := a.signalHub()
			ch, cancel := hub.wait(k)
			defer cancel()
			var tc <-chan time.Time
			if timeout > 0 {
				t := time.NewTimer(timeout)
				defer t.Stop()
				tc = t.C
			}
			select {
			case data := <-ch:
				c.Var(to, data)
				return nil
			case <-tc:
				if failOnTimeout {
					return Err(504, "waitEvent timeout: "+k)
				}
				return flowSignal{"timeout"}
			case <-c.Context().Done():
				return c.Context().Err()
			}
		}, true, nil

	case "logic.dedupe":
		keyExpr := getStr("key")
		ttl := time.Duration(cfgInt(cfg, "ttl_ms", 0)) * time.Millisecond
		return func(c Ctx) error {
			cc := c.(*ctx)
			k, err := RenderTemplateString(cc, keyExpr)
			if err != nil {
				return err
			}
			full := n.Name + "\x00" + k
			now := time.Now()
			hub := a.signalHub()
			hub.mu.Lock()
			defer hub.mu.Unlock()
			if exp, seen := hub.seen[full]; seen && (exp.IsZero() || now.Before(exp)) {
				return flowSignal{"duplicate"}
			}
			var exp time.Time
			if ttl > 0 {
				exp = now.Add(ttl)
			}
			hub.seen[full] = exp
			return nil
		}, true, nil

	case "workflow.call":
		name := getStr("workflow")
		to := dflt(to, "result")
		input, _ := cfg["input"].(map[string]any)
		return func(c Ctx) error {
			cc := c.(*ctx)
			var def *WorkflowDef
			for _, w := range a.Workflows() {
				if w.Name == name {
					def = w
					break
				}
			}
			if def == nil {
				return fmt.Errorf("vayu: sub-workflow %q not found", name)
			}
			parent := cc.fork()
			child := cc.fork()
			for k, v := range input {
				if s, ok := v.(string); ok && containsTemplate(s) {
					val, err := EvalTemplate(parent, s)
					if err != nil {
						return err
					}
					v = val
				}
				child.Var(k, v)
			}
			if err := a.executeWorkflowDef(child, def); err != nil {
				return err
			}
			if r := child.Var("result"); r != nil {
				c.Var(to, r)
			} else {
				c.Var(to, child.snapVars())
			}
			return nil
		}, true, nil

	case "data.range":
		start, end, step := cfgInt(cfg, "start", 0), cfgInt(cfg, "end", 0), cfgInt(cfg, "step", 1)
		if step == 0 {
			step = 1
		}
		to := dflt(to, "items")
		return func(c Ctx) error {
			var out []any
			for i := start; (step > 0 && i < end) || (step < 0 && i > end); i += step {
				out = append(out, float64(i))
			}
			c.Var(to, out)
			return nil
		}, true, nil
	case "data.limit":
		count, offset := cfgInt(cfg, "count", 10), cfgInt(cfg, "offset", 0)
		to := dflt(to, dflt(from, "items"))
		return func(c Ctx) error {
			l := list(c, from, "items")
			if offset > len(l) {
				offset = len(l)
			}
			l = l[offset:]
			if count < len(l) {
				l = l[:count]
			}
			c.Var(to, l)
			return nil
		}, true, nil
	case "data.unique":
		key := getStr("key")
		to := dflt(to, dflt(from, "items"))
		return func(c Ctx) error {
			seen := map[string]bool{}
			var out []any
			for _, it := range list(c, from, "items") {
				k := it
				if key != "" {
					k = dig(it, key)
				}
				s := fmt.Sprintf("%v", k)
				if !seen[s] {
					seen[s] = true
					out = append(out, it)
				}
			}
			c.Var(to, out)
			return nil
		}, true, nil
	case "data.flatten":
		depth := cfgInt(cfg, "depth", 1)
		to := dflt(to, dflt(from, "items"))
		var flat func(l []any, d int) []any
		flat = func(l []any, d int) []any {
			var out []any
			for _, it := range l {
				if sub, ok := it.([]any); ok && d > 0 {
					out = append(out, flat(sub, d-1)...)
				} else {
					out = append(out, it)
				}
			}
			return out
		}
		return func(c Ctx) error {
			c.Var(to, flat(list(c, from, "items"), depth))
			return nil
		}, true, nil
	case "data.groupBy":
		key := getStr("key")
		to := dflt(to, "groups")
		return func(c Ctx) error {
			groups := map[string]any{}
			for _, it := range list(c, from, "items") {
				k := fmt.Sprint(dig(it, key))
				g, _ := groups[k].([]any)
				groups[k] = append(g, it)
			}
			c.Var(to, groups)
			return nil
		}, true, nil
	case "data.reverse":
		to := dflt(to, dflt(from, "items"))
		return func(c Ctx) error {
			l := list(c, from, "items")
			out := make([]any, len(l))
			for i, v := range l {
				out[len(l)-1-i] = v
			}
			c.Var(to, out)
			return nil
		}, true, nil
	case "data.zip":
		with := getStr("with")
		to := dflt(to, "zipped")
		return func(c Ctx) error {
			a1, b1 := list(c, from, "items"), list(c, with, "")
			n := len(a1)
			if len(b1) < n {
				n = len(b1)
			}
			out := make([]any, n)
			for i := 0; i < n; i++ {
				out[i] = []any{a1[i], b1[i]}
			}
			c.Var(to, out)
			return nil
		}, true, nil
	case "data.pick", "data.omit":
		var fields []string
		if raw, ok := cfg["fields"].([]any); ok {
			for _, f := range raw {
				if s, ok := f.(string); ok {
					fields = append(fields, s)
				}
			}
		}
		sort.Strings(fields)
		omit := n.Type == "data.omit"
		to := dflt(to, dflt(from, "object"))
		return func(c Ctx) error {
			src, _ := c.Var(dflt(from, "object")).(map[string]any)
			out := map[string]any{}
			has := func(k string) bool {
				i := sort.SearchStrings(fields, k)
				return i < len(fields) && fields[i] == k
			}
			for k, v := range src {
				if has(k) != omit {
					out[k] = v
				}
			}
			c.Var(to, out)
			return nil
		}, true, nil
	}
	return nil, false, nil
}

func joinPorts(p []string) string {
	out := ""
	for i, s := range p {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

func containsTemplate(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '{' && s[i+1] == '{' {
			return true
		}
	}
	return false
}

// ---- signals (logic.waitEvent) ----

type wfSignalHub struct {
	mu      sync.Mutex
	waiters map[string][]chan any
	pending map[string][]any
	seen    map[string]time.Time
}

var signalHubs sync.Map // *App -> *wfSignalHub

func (a *App) signalHub() *wfSignalHub {
	if v, ok := signalHubs.Load(a); ok {
		return v.(*wfSignalHub)
	}
	v, _ := signalHubs.LoadOrStore(a, &wfSignalHub{
		waiters: map[string][]chan any{}, pending: map[string][]any{}, seen: map[string]time.Time{}})
	return v.(*wfSignalHub)
}

func (h *wfSignalHub) wait(key string) (<-chan any, func()) {
	ch := make(chan any, 1)
	h.mu.Lock()
	if p := h.pending[key]; len(p) > 0 {
		ch <- p[0]
		if len(p) == 1 {
			delete(h.pending, key)
		} else {
			h.pending[key] = p[1:]
		}
		h.mu.Unlock()
		return ch, func() {}
	}
	h.waiters[key] = append(h.waiters[key], ch)
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		ws := h.waiters[key]
		for i, w := range ws {
			if w == ch {
				h.waiters[key] = append(ws[:i:i], ws[i+1:]...)
				break
			}
		}
		if len(h.waiters[key]) == 0 {
			delete(h.waiters, key)
		}
	}
}

// SignalWorkflow resumes every logic.waitEvent node waiting on key and
// returns how many were released. If none is waiting yet the signal is
// buffered and delivered to the next waiter (so an approval that arrives
// early is not lost).
func (a *App) SignalWorkflow(key string, data any) int {
	h := a.signalHub()
	h.mu.Lock()
	defer h.mu.Unlock()
	ws := h.waiters[key]
	if len(ws) == 0 {
		h.pending[key] = append(h.pending[key], data)
		return 0
	}
	for _, w := range ws {
		w <- data
	}
	delete(h.waiters, key)
	return len(ws)
}
