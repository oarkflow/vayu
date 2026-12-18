package vayu

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu/json"
)

// Execution is one workflow run with per-node trace.
type Execution struct {
	ID         int64       `json:"id"`
	Workflow   string      `json:"workflow"`
	Status     string      `json:"status"` // running|succeeded|failed
	StartedAt  time.Time   `json:"started_at"`
	DurationMs float64     `json:"duration_ms"`
	Error      string      `json:"error,omitempty"`
	Steps      []StepTrace `json:"steps"`
	Input      []byte      `json:"input,omitempty"`
}

// StepTrace is one node's execution record.
type StepTrace struct {
	Name       string  `json:"name"`
	Status     string  `json:"status"` // succeeded|failed|skipped
	DurationMs float64 `json:"duration_ms"`
	Error      string  `json:"error,omitempty"`
}

func (a *App) recordExecution(e *Execution) {
	a.execMu.Lock()
	defer a.execMu.Unlock()
	a.executions = append(a.executions, e)
	if len(a.executions) > 1000 {
		a.executions = a.executions[len(a.executions)-1000:]
	}
}

// Executions returns recent workflow executions (newest last).
func (a *App) Executions() []*Execution {
	a.execMu.Lock()
	defer a.execMu.Unlock()
	return append([]*Execution{}, a.executions...)
}

type flowStep struct {
	name     string
	run      Handler
	parallel []namedHandler
	policy   JoinPolicy
	cond     string
	thenH    Handler
	elseH    Handler
	isIf     bool
}

type namedHandler struct {
	name string
	h    Handler
}

// JoinPolicy controls parallel fan-in.
type JoinPolicy int

const (
	AllMustSucceed JoinPolicy = iota
	AnySuccess
	FirstSuccess
)

// Named wraps a handler with a node name (traces, $node["Name"]).
func Named(name string, h Handler) namedHandler { return namedHandler{name, h} }

// Flow is a workflow/DAG builder. A flow is compiled to a flat plan of
// steps; branching, parallel fan-out/fan-in, retries and error handling
// are steps in the plan.
type Flow struct {
	app     *App
	name    string
	steps   []flowStep
	timeout time.Duration
	seq     int
}

// Flow creates a named workflow.
func (a *App) Flow(name string) *Flow {
	f := &Flow{app: a, name: name}
	a.flows[name] = f
	return f
}

func (f *Flow) stepName(h Handler) string {
	f.seq++
	return fmt.Sprintf("step-%d", f.seq)
}

func toNamed(f *Flow, v any) namedHandler {
	switch t := v.(type) {
	case namedHandler:
		return t
	case Handler:
		return namedHandler{f.stepName(t), t}
	case func(c Ctx) error:
		return namedHandler{f.stepName(t), t}
	case string:
		// registered node by name, e.g. Then("llm.chat")
		if h, ok := f.app.nodes[t]; ok {
			return namedHandler{t, h}
		}
		panic(fmt.Sprintf("vayu: unknown node %q (RegisterNode first)", t))
	default:
		panic(fmt.Sprintf("vayu: flow step must be Handler or Named(...), got %T", v))
	}
}

// Then appends sequential node(s).
func (f *Flow) Then(nodes ...any) *Flow {
	for _, n := range nodes {
		nh := toNamed(f, n)
		f.steps = append(f.steps, flowStep{name: nh.name, run: nh.h})
	}
	return f
}

// If adds a condition branch step.
func (f *Flow) If(condition string, thenH, elseH Handler) *Flow {
	f.steps = append(f.steps, flowStep{
		name: "if", isIf: true, cond: condition, thenH: thenH, elseH: elseH,
	})
	return f
}

// Branch is an alias for If.
func (f *Flow) Branch(condition string, thenH, elseH Handler) *Flow {
	return f.If(condition, thenH, elseH)
}

// Parallel adds a fan-out step; the next step is the join point.
func (f *Flow) Parallel(policy JoinPolicy, nodes ...any) *Flow {
	var hs []namedHandler
	for _, n := range nodes {
		hs = append(hs, toNamed(f, n))
	}
	f.steps = append(f.steps, flowStep{name: "parallel", parallel: hs, policy: policy})
	return f
}

// Join is a no-op marker documenting the fan-in point (Parallel already joins).
func (f *Flow) Join(policy ...JoinPolicy) *Flow { return f }

// Timeout sets the whole-flow timeout.
func (f *Flow) Timeout(d time.Duration) *Flow { f.timeout = d; return f }

// Respond appends a final JSON response step.
func (f *Flow) Respond(status int, v any) *Flow {
	return f.Then(Named("respond", func(c Ctx) error {
		c.Status(status)
		if fn, ok := v.(func(c Ctx) any); ok {
			return c.JSON(fn(c))
		}
		return c.JSON(v)
	}))
}

// Handler returns the flow as a Handler (use in routes/subflows).
func (f *Flow) Handler() Handler {
	return func(c Ctx) error { return f.execute(c.(*ctx)) }
}

// OnRoute registers the flow as an HTTP trigger route.
func (f *Flow) OnRoute(method, path string) *Route {
	return f.app.Method(method, path, f.Handler())
}

// On is shorthand: f.On("POST", "/checkout").
func (f *Flow) On(method, path string) *Flow {
	f.OnRoute(method, path)
	return f
}

func (f *Flow) execute(c *ctx) error {
	id := atomic.AddInt64(&f.app.execSeq, 1)
	exec := &Execution{ID: id, Workflow: f.name, Status: "running", StartedAt: time.Now()}
	f.app.journalWrite(journalEvent{Type: "started", ID: id, Workflow: f.name})
	start := time.Now()
	err := f.runSteps(c, exec)
	exec.DurationMs = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		exec.Status = "failed"
		exec.Error = err.Error()
	} else {
		exec.Status = "succeeded"
	}
	f.app.recordExecution(exec)
	f.app.journalWrite(journalEvent{Type: "finished", ID: id, Workflow: f.name,
		Status: exec.Status, Error: exec.Error})
	return err
}

func (f *Flow) runSteps(c *ctx, exec *Execution) error {
	deadline := time.Time{}
	if f.timeout > 0 {
		deadline = time.Now().Add(f.timeout)
	}
	for _, s := range f.steps {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return Err(504, "workflow timeout")
		}
		if err := f.runStep(c, exec, s); err != nil {
			return err
		}
	}
	return nil
}

func (f *Flow) runStep(c *ctx, exec *Execution, s flowStep) error {
	start := time.Now()
	var err error
	switch {
	case s.isIf:
		var ok bool
		ok, err = EvalCondition(c, s.cond)
		if err == nil {
			h := s.elseH
			branch := "false"
			if ok {
				h = s.thenH
				branch = "true"
			}
			c.setOutput("if", branch)
			if h != nil {
				err = h(c)
			}
		}
	case len(s.parallel) > 0:
		err = runParallel(c, s)
	default:
		err = s.run(c)
	}
	tr := StepTrace{Name: s.name, Status: "succeeded",
		DurationMs: float64(time.Since(start).Microseconds()) / 1000}
	if err != nil {
		tr.Status = "failed"
		tr.Error = err.Error()
	}
	exec.Steps = append(exec.Steps, tr)
	return err
}

func runParallel(c *ctx, s flowStep) error {
	type result struct {
		name    string
		err     error
		vars    map[string]any
		outputs map[string]any
	}
	results := make(chan result, len(s.parallel))
	var results2 []result
	var wg sync.WaitGroup
	for _, nh := range s.parallel {
		wg.Add(1)
		go func(nh namedHandler) {
			defer wg.Done()
			// Branch isolation: each branch gets a cloned Ctx with
			// copied vars/outputs; changes merge back at join.
			bc := *c
			bc.vars = snapshotMap(c.vars)
			bc.outputs = snapshotMap(c.outputs)
			bc.locals = snapshotMap(c.locals)
			err := func() (err error) {
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("panic in %s: %v", nh.name, r)
					}
				}()
				return nh.h(&bc)
			}()
			results <- result{nh.name, err, bc.vars, bc.outputs}
		}(nh)
	}
	wg.Wait()
	close(results)
	for r := range results {
		c.stateMu.Lock()
		if c.vars == nil {
			c.vars = map[string]any{}
		}
		for k, v := range r.vars {
			c.vars[k] = v
		}
		if c.outputs == nil {
			c.outputs = map[string]any{}
		}
		for k, v := range r.outputs {
			c.outputs[k] = v
		}
		c.stateMu.Unlock()
		// Re-queue for error accounting below.
		results2 = append(results2, r)
	}
	var errs []string
	succeeded := 0
	for _, r := range results2 {
		if r.err != nil {
			errs = append(errs, r.name+": "+r.err.Error())
		} else {
			succeeded++
		}
	}
	switch s.policy {
	case AnySuccess, FirstSuccess:
		if succeeded > 0 {
			return nil
		}
		return Err(500, "all parallel branches failed: "+strings.Join(errs, "; "))
	default: // AllMustSucceed
		if len(errs) > 0 {
			return Err(500, "parallel branch failed: "+strings.Join(errs, "; "))
		}
		return nil
	}
}

// ---- node helpers ----

// RetryNode wraps a handler with retries + exponential backoff. The
// caller is responsible for idempotency (see method registry semantics).
func RetryNode(attempts int, backoff time.Duration, h Handler) Handler {
	return func(c Ctx) error {
		var err error
		delay := backoff
		for i := 0; i < attempts; i++ {
			if err = h(c); err == nil {
				return nil
			}
			if i < attempts-1 {
				time.Sleep(delay)
				delay *= 2
			}
		}
		return err
	}
}

// TimeoutNode bounds one node.
func TimeoutNode(d time.Duration, h Handler) Handler {
	return func(c Ctx) error {
		done := make(chan error, 1)
		go func() { done <- h(c) }()
		select {
		case err := <-done:
			return err
		case <-time.After(d):
			return Err(504, "node timeout")
		}
	}
}

// ValidateRequired checks required JSON fields exist and are non-empty.
func ValidateRequired(fields ...string) Handler {
	return func(c Ctx) error {
		data, _ := c.JSONData().(map[string]any)
		var missing []string
		for _, f := range fields {
			if data == nil || data[f] == nil || data[f] == "" {
				missing = append(missing, f)
			}
		}
		if len(missing) > 0 {
			return Err(422, "missing required fields: "+strings.Join(missing, ", "))
		}
		return nil
	}
}

// SetVar node: sets a workflow variable.
func SetVar(key string, value any) Handler {
	return func(c Ctx) error { c.Var(key, value); return nil }
}

// ---- JSON workflow definitions ----

// TriggerDef is a workflow trigger in JSON form.
type TriggerDef struct {
	Type        string `json:"type"` // http.route | http.webhook | schedule.cron | manual
	Method      string `json:"method,omitempty"`
	Path        string `json:"path,omitempty"`
	Cron        string `json:"cron,omitempty"`
	IntervalSec int    `json:"interval_sec,omitempty"`
	Event       string `json:"event,omitempty"`
}

// NodeDef is a workflow node in JSON form.
type NodeDef struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	Config     map[string]any `json:"config,omitempty"`
	Credential string         `json:"credential,omitempty"`
	// Join: "all" waits for every incoming edge before executing
	// (proper join semantics); default "any" runs on first arrival.
	Join string `json:"join,omitempty"`
}

// EdgeDef connects node output ports. Condition makes it a conditional edge.
type EdgeDef struct {
	From      string `json:"from"`
	Port      string `json:"port,omitempty"` // main|true|false|error
	To        string `json:"to"`
	Condition string `json:"condition,omitempty"`
	Label     string `json:"label,omitempty"`
}

// WorkflowDef is the JSON workflow model (same graph the builder creates).
type WorkflowDef struct {
	Name           string       `json:"name"`
	Version        int          `json:"version,omitempty"`
	RequiredInputs []string     `json:"required_inputs,omitempty"`
	Triggers       []TriggerDef `json:"triggers"`
	Nodes          []NodeDef    `json:"nodes"`
	Edges          []EdgeDef    `json:"edges"`
	Settings       struct {
		TimeoutMs int `json:"timeout_ms,omitempty"`
	} `json:"settings,omitempty"`
}

// RegisterNode registers a custom node usable from JSON workflows by name.
func (a *App) RegisterNode(name string, h Handler) *App {
	a.nodes[name] = h
	return a
}

// LoadWorkflowJSON parses, validates and activates a JSON workflow.
// HTTP triggers are registered as routes immediately.
func (a *App) LoadWorkflowJSON(data []byte) (*WorkflowDef, error) {
	var def WorkflowDef
	if err := json.Unmarshal(data, &def); err != nil {
		return nil, fmt.Errorf("vayu: workflow JSON: %w", err)
	}
	if err := a.validateWorkflow(&def); err != nil {
		return nil, err
	}
	a.workflows[def.Name] = &def
	for _, tr := range def.Triggers {
		d := def
		switch tr.Type {
		case "schedule.cron":
			_ = a.Schedule(def.Name, tr.Cron, func(c Ctx) error {
				cc := c.(*ctx)
				return a.executeWorkflowDef(cc, &d)
			})
		case "schedule.interval":
			sec := tr.IntervalSec
			if sec <= 0 {
				sec = 60
			}
			a.Every(def.Name, time.Duration(sec)*time.Second, func(c Ctx) error {
				cc := c.(*ctx)
				return a.executeWorkflowDef(cc, &d)
			})
		case "event.emit":
			a.OnEvent(tr.Event, func(c Ctx) error {
				cc := c.(*ctx)
				return a.executeWorkflowDef(cc, &d)
			})
		}
		if tr.Type == "http.route" || tr.Type == "http.webhook" {
			method := tr.Method
			if method == "" {
				method = "POST"
			}
			a.Method(method, tr.Path, func(c Ctx) error {
				cc := c.(*ctx)
				return a.executeWorkflowDef(cc, &d)
			})
		}
	}
	return &def, nil
}

func (a *App) validateWorkflow(def *WorkflowDef) error {
	if def.Name == "" {
		return fmt.Errorf("vayu: workflow name required")
	}
	names := map[string]bool{}
	for _, n := range def.Nodes {
		if names[n.Name] {
			return fmt.Errorf("vayu: duplicate node %q", n.Name)
		}
		names[n.Name] = true
		if _, err := a.nodeHandler(n); err != nil {
			return err
		}
	}
	for _, e := range def.Edges {
		if !names[e.From] || !names[e.To] {
			return fmt.Errorf("vayu: edge %q -> %q references unknown node", e.From, e.To)
		}
		if e.Condition != "" {
			if _, err := CompileCondition(e.Condition); err != nil {
				return fmt.Errorf("vayu: edge %q->%q condition: %w", e.From, e.To, err)
			}
		}
	}
	// Cycle check (DFS).
	adj := map[string][]string{}
	for _, e := range def.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	state := map[string]int{} // 0 unvisited 1 in-stack 2 done
	var visit func(string) error
	visit = func(n string) error {
		if state[n] == 1 {
			return fmt.Errorf("vayu: workflow %q has a cycle at node %q (use loop nodes)", def.Name, n)
		}
		if state[n] == 2 {
			return nil
		}
		state[n] = 1
		for _, m := range adj[n] {
			if err := visit(m); err != nil {
				return err
			}
		}
		state[n] = 2
		return nil
	}
	for _, n := range def.Nodes {
		if err := visit(n.Name); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) executeWorkflowDef(c *ctx, def *WorkflowDef) error {
	id := atomic.AddInt64(&a.execSeq, 1)
	exec := &Execution{ID: id, Workflow: def.Name, Status: "running", StartedAt: time.Now(), Input: append([]byte{}, c.body...)}
	a.journalWrite(journalEvent{Type: "started", ID: id, Workflow: def.Name})
	start := time.Now()
	// Entry nodes: no incoming edges.
	hasIncoming := map[string]bool{}
	for _, e := range def.Edges {
		hasIncoming[e.To] = true
	}
	var entries []string
	for _, n := range def.Nodes {
		if !hasIncoming[n.Name] {
			entries = append(entries, n.Name)
		}
	}
	sort.Strings(entries)
	var mu sync.Mutex
	visited := map[string]bool{}
	arrivals := map[string]int{}
	indegree := map[string]int{}
	for _, e := range def.Edges {
		indegree[e.To]++
	}
	var runNode func(name string) error
	runNode = func(name string) error {
		// Join semantics: nodes with join="all" execute only after
		// every incoming edge has arrived.
		for i := range def.Nodes {
			if def.Nodes[i].Name == name && def.Nodes[i].Join == "all" {
				mu.Lock()
				arrivals[name]++
				ready := arrivals[name] >= indegree[name]
				mu.Unlock()
				if !ready {
					return nil
				}
				break
			}
		}
		mu.Lock()
		if visited[name] {
			mu.Unlock()
			return nil // join point already executed
		}
		visited[name] = true
		mu.Unlock()
		var node *NodeDef
		for i := range def.Nodes {
			if def.Nodes[i].Name == name {
				node = &def.Nodes[i]
				break
			}
		}
		h, err := a.nodeHandler(*node)
		if err != nil {
			return err
		}
		if skip, _ := c.locals["resume_skip"].(map[string]bool); skip[name] {
			// Durable resume: node already completed in a previous
			// execution; follow its main edges without re-running.
			c.flowPort = "main"
			var next []string
			for _, e := range def.Edges {
				if e.From == name && (e.Port == "" || e.Port == "main") {
					next = append(next, e.To)
				}
			}
			for _, n := range next {
				if err := runNode(n); err != nil {
					return err
				}
			}
			return nil
		}
		c.flowPort = "main"
		nstart := time.Now()
		runErr := h(c)
		port := c.flowPort
		if runErr != nil {
			port = "error"
		}
		a.journalWrite(journalEvent{Type: "step", ID: id, Workflow: def.Name,
			Status:  map[bool]string{true: "failed", false: "succeeded"}[runErr != nil],
			Error:   name,
			Vars:    snapshotMap(c.vars),
			Outputs: snapshotMap(c.outputs)})
		mu.Lock()
		tr := StepTrace{Name: name, Status: "succeeded",
			DurationMs: float64(time.Since(nstart).Microseconds()) / 1000}
		if runErr != nil {
			tr.Status, tr.Error = "failed", runErr.Error()
		}
		exec.Steps = append(exec.Steps, tr)
		mu.Unlock()
		// Follow matching edges; fan-out runs in parallel.
		var next []string
		for _, e := range def.Edges {
			if e.From != name {
				continue
			}
			ep := e.Port
			if ep == "" {
				ep = "main"
			}
			if ep != port {
				continue
			}
			if e.Condition != "" {
				ok, cerr := EvalCondition(c, e.Condition)
				if cerr != nil {
					return cerr
				}
				if !ok {
					continue
				}
			}
			next = append(next, e.To)
		}
		if runErr != nil && len(next) == 0 {
			return runErr // unhandled error
		}
		if len(next) == 1 {
			return runNode(next[0])
		}
		var wg sync.WaitGroup
		errs := make(chan error, len(next))
		for _, n := range next {
			wg.Add(1)
			go func(n string) { defer wg.Done(); errs <- runNode(n) }(n)
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			if e != nil {
				return e
			}
		}
		return nil
	}
	var err error
	for _, e := range entries {
		if err = runNode(e); err != nil {
			break
		}
	}
	exec.DurationMs = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		exec.Status, exec.Error = "failed", err.Error()
	} else {
		exec.Status = "succeeded"
	}
	if err == nil {
		a.metricsStore().workflowsOK.Add(1)
	} else {
		a.metricsStore().workflowsFail.Add(1)
	}
	a.recordExecution(exec)
	a.journalWrite(journalEvent{Type: "finished", ID: id, Workflow: def.Name,
		Status: exec.Status, Error: exec.Error})
	if err != nil && a.errorWorkflow != "" && def.Name != a.errorWorkflow {
		if h, ok := a.workflowHandler(a.errorWorkflow); ok {
			ec := newCtx(a)
			ec.Var("error", err.Error())
			ec.Var("workflow", def.Name)
			ec.Var("executionId", float64(id))
			_ = h(ec)
		}
	}
	return err
}

// nodeHandler resolves a JSON node type to a Handler.
func (a *App) nodeHandler(n NodeDef) (Handler, error) {
	cfg := n.Config
	getStr := func(k string) string { s, _ := cfg[k].(string); return s }
	switch n.Type {
	case "logic.if":
		cond := getStr("condition")
		if _, err := CompileCondition(cond); err != nil {
			return nil, fmt.Errorf("vayu: node %q condition: %w", n.Name, err)
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			ok, err := EvalCondition(cc, cond)
			if err != nil {
				return err
			}
			if ok {
				cc.flowPort = "true"
			} else {
				cc.flowPort = "false"
			}
			return nil
		}, nil
	case "data.set":
		return func(c Ctx) error {
			for k, v := range cfg {
				c.Var(k, v)
			}
			return nil
		}, nil
	case "data.validate":
		var fields []string
		if raw, ok := cfg["required"].([]any); ok {
			for _, f := range raw {
				if s, ok := f.(string); ok {
					fields = append(fields, s)
				}
			}
		}
		return ValidateRequired(fields...), nil
	case "http.respond", "http.respondJSON":
		status := 200
		if s, ok := cfg["status"].(float64); ok {
			status = int(s)
		}
		body := cfg["body"]
		return func(c Ctx) error {
			cc := c.(*ctx)
			c.Status(status)
			if body != nil {
				return c.JSON(body)
			}
			return c.JSON(Map{"ok": true, "vars": cc.vars})
		}, nil
	case "util.log":
		msg := getStr("message")
		return func(c Ctx) error {
			fmt.Printf("[workflow] %s\n", msg)
			return nil
		}, nil
	case "util.delay":
		ms := 0
		if v, ok := cfg["ms"].(float64); ok {
			ms = int(v)
		}
		return func(c Ctx) error {
			time.Sleep(time.Duration(ms) * time.Millisecond)
			return nil
		}, nil
	case "auth.require":
		token := getStr("token")
		return func(c Ctx) error {
			got := strings.TrimPrefix(c.Get("Authorization"), "Bearer ")
			if token != "" && got != token {
				return Err(401, "unauthorized")
			}
			return nil
		}, nil
	case "api.httpCall", "http.request":
		return a.httpRequestNode(n), nil
	case "util.noop":
		return func(c Ctx) error { return nil }, nil
	case "data.transform":
		// config: {targetVar: "{{ $json.field }}" or literal, ...}
		return func(c Ctx) error {
			cc := c.(*ctx)
			for k, v := range cfg {
				if s, ok := v.(string); ok && strings.Contains(s, "{{") {
					val, err := EvalTemplate(cc, s)
					if err != nil {
						return err
					}
					c.Var(k, val)
				} else {
					c.Var(k, v)
				}
			}
			return nil
		}, nil
	case "logic.switch":
		// config: {on: "{{ $json.kind }}"} -> flow port = value
		on := getStr("on")
		return func(c Ctx) error {
			cc := c.(*ctx)
			val, err := EvalTemplate(cc, on)
			if err != nil {
				return err
			}
			cc.flowPort = fmt.Sprint(val)
			return nil
		}, nil
	case "crypto.hash":
		// config: {from: "varName"|"body", to: "varName"}
		from, to := getStr("from"), getStr("to")
		if to == "" {
			to = "hash"
		}
		return func(c Ctx) error {
			var data []byte
			if from == "" || from == "body" {
				data = c.Body()
			} else {
				data = []byte(fmt.Sprint(c.Var(from)))
			}
			sum := sha256.Sum256(data)
			c.Var(to, hex.EncodeToString(sum[:]))
			return nil
		}, nil
	case "time.now":
		to := getStr("to")
		if to == "" {
			to = "now"
		}
		return func(c Ctx) error {
			c.Var(to, time.Now().UTC().Format(time.RFC3339))
			return nil
		}, nil
	case "text.template":
		// config: {template: "Hello {{ $vars.name }}", to: "varName"}
		tmpl, to := getStr("template"), getStr("to")
		if to == "" {
			to = "text"
		}
		return func(c Ctx) error {
			cc := c.(*ctx)
			out, err := RenderTemplateString(cc, tmpl)
			if err != nil {
				return err
			}
			c.Var(to, out)
			return nil
		}, nil
	case "file.read":
		path, to := getStr("path"), getStr("to")
		if to == "" {
			to = "file"
		}
		return func(c Ctx) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			c.Var(to, string(data))
			return nil
		}, nil
	case "file.write":
		path, from := getStr("path"), getStr("from")
		return func(c Ctx) error {
			var data []byte
			if from == "" || from == "body" {
				data = c.Body()
			} else {
				data = []byte(fmt.Sprint(c.Var(from)))
			}
			return os.WriteFile(path, data, 0o644)
		}, nil
	case "data.jsonParse":
		from, to := getStr("from"), getStr("to")
		if to == "" {
			to = "parsed"
		}
		return func(c Ctx) error {
			var raw []byte
			if from == "" || from == "body" {
				raw = c.Body()
			} else {
				raw = []byte(fmt.Sprint(c.Var(from)))
			}
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return err
			}
			c.Var(to, v)
			return nil
		}, nil
	case "data.jsonStringify":
		from, to := getStr("from"), getStr("to")
		if to == "" {
			to = "json"
		}
		return func(c Ctx) error {
			b, err := json.Marshal(c.Var(from))
			if err != nil {
				return err
			}
			c.Var(to, string(b))
			return nil
		}, nil
	default:
		if h, ok := a.builtinNode(n); ok {
			return h, nil
		}
		if h, ok := a.builtinNode2(n); ok {
			return h, nil
		}
		if h, ok := a.nodes[n.Type]; ok {
			return h, nil
		}
		if h, ok := a.nodes[n.Name]; ok {
			return h, nil
		}
		return nil, fmt.Errorf("vayu: unknown node type %q (register it with RegisterNode)", n.Type)
	}
}

// Workflows returns loaded JSON workflow definitions.
func (a *App) Workflows() []*WorkflowDef {
	var out []*WorkflowDef
	for _, w := range a.workflows {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// snapshotMap copies a map for journaling (JSON-marshalable values only;
// non-marshalable values are dropped by journalWrite's Marshal failure
// guard per-event, so filter here to keep the step record).
func snapshotMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if _, err := json.Marshal(v); err == nil {
			out[k] = v
		}
	}
	return out
}
