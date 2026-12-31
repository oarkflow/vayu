package vayu

import (
	"crypto/sha256"
	"crypto/subtle"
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
	// Vars is the final variable set (values clipped for size) and Lineage
	// maps each variable to the node that last produced it.
	Vars    map[string]any    `json:"vars,omitempty"`
	Lineage map[string]string `json:"lineage,omitempty"`
}

// StepTrace is one node's execution record.
type StepTrace struct {
	Name       string  `json:"name"`
	Status     string  `json:"status"` // succeeded|failed|skipped
	DurationMs float64 `json:"duration_ms"`
	Error      string  `json:"error,omitempty"`

	// Data / context lineage (JSON workflows).
	Seq       int64          `json:"seq,omitempty"`     // global execution order
	Type      string         `json:"type,omitempty"`    // node type
	Port      string         `json:"port,omitempty"`    // output port(s) fired
	Attempt   int            `json:"attempt,omitempty"` // attempts used (retry)
	Path      string         `json:"path,omitempty"`    // loop path, e.g. outer[1]/inner[0]
	From      []string       `json:"from,omitempty"`    // upstream nodes that fed this step
	Input     map[string]any `json:"input,omitempty"`   // upstream node -> its output
	Mapped    map[string]any `json:"mapped,omitempty"`  // values from the node's "inputs" mapping
	Output    map[string]any `json:"output,omitempty"`  // variables written by this node
	Config    map[string]any `json:"config,omitempty"`  // node configuration
	Pinned    bool           `json:"pinned,omitempty"`  // output came from pinned data
	Reason    string         `json:"reason,omitempty"`  // why a step was skipped
	StartedAt time.Time      `json:"started_at,omitempty"`
}

func (a *App) recordExecution(e *Execution) {
	a.execMu.Lock()
	a.executions = append(a.executions, e)
	if len(a.executions) > 1000 {
		a.executions = a.executions[len(a.executions)-1000:]
	}
	a.execMu.Unlock()

	if e != nil && e.Workflow != "" {
		ev := "workflow.completed"
		if e.Status == "failed" {
			ev = "workflow.failed"
		}
		a.Emit(ev, Map{
			"id":          e.ID,
			"workflow":    e.Workflow,
			"status":      e.Status,
			"duration_ms": e.DurationMs,
			"error":       e.Error,
		})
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
		ok, err = f.app.EvalRule(c, s.cond)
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
	// JoinCount is the quorum for join="n" (run after N incoming edges fired).
	// join="each" runs the node once per fired incoming edge.
	JoinCount int `json:"join_count,omitempty"`
	// EdgeMode: "all" (default; every matching edge fires, i.e. fan-out) or
	// "first" (exclusive gateway: only the first matching edge by priority).
	EdgeMode string `json:"edge_mode,omitempty"`
	// OnError: "" (route to the error port / fail), "continue" (carry on via
	// the main port with $vars.error set).
	OnError      string  `json:"on_error,omitempty"`
	Retry        int     `json:"retry,omitempty"`          // extra attempts
	RetryDelayMs int     `json:"retry_delay_ms,omitempty"` // delay between attempts
	RetryBackoff float64 `json:"retry_backoff,omitempty"`  // delay multiplier (>1 = exponential)
	TimeoutMs    int     `json:"timeout_ms,omitempty"`     // per-node timeout
	// Disabled passes through without executing (like n8n's deactivated node).
	Disabled bool `json:"disabled,omitempty"`
	// RunIf guards the node: when the expression is false the node is skipped
	// (its outgoing edges are dead, like an untaken branch).
	RunIf string `json:"run_if,omitempty"`
	// AlwaysRun makes a cleanup ("finally") node: it runs even when every
	// inbound branch is dead or the run already failed.
	AlwaysRun bool `json:"always_run,omitempty"`
	// Once executes the node at most once per workflow execution, even when it
	// is reached repeatedly (loop bodies, join=each).
	Once bool `json:"once,omitempty"`
	// Inputs maps variable names to expressions evaluated just before the node
	// runs (explicit data wiring: {"items": "{{ $node.fetch.output }}"}).
	Inputs map[string]any `json:"inputs,omitempty"`
	// Output names the variable that holds this node's result for
	// $node.<name>.output (default: config.to, else everything it wrote).
	Output string `json:"output,omitempty"`
	// Pinned replaces execution with fixed output variables (test data).
	Pinned map[string]any `json:"pinned,omitempty"`
	// Notes is free-form documentation shown in the editor.
	Notes string `json:"notes,omitempty"`
}

// EdgeDef connects node output ports. Condition makes it a conditional edge.
type EdgeDef struct {
	From      string `json:"from"`
	Port      string `json:"port,omitempty"` // main|true|false|error
	To        string `json:"to"`
	Condition string `json:"condition,omitempty"`
	Label     string `json:"label,omitempty"`
	// Priority orders sibling edges (lower first); used by edge_mode "first".
	Priority int `json:"priority,omitempty"`
	// Default marks the fallback edge, taken when no sibling edge matched.
	Default bool `json:"default,omitempty"`
}

// WorkflowDef is the JSON workflow model (same graph the builder creates).
type WorkflowDef struct {
	Name string `json:"name"`
	// Signature/Signer: optional Ed25519 signature over the canonical
	// definition (SignWorkflow). Required when the app sets
	// WorkflowSecurityConfig.RequireSigned.
	Signature      string       `json:"signature,omitempty"`
	Signer         string       `json:"signer,omitempty"`
	Version        int          `json:"version,omitempty"`
	RequiredInputs []string     `json:"required_inputs,omitempty"`
	Triggers       []TriggerDef `json:"triggers"`
	Nodes          []NodeDef    `json:"nodes"`
	Edges          []EdgeDef    `json:"edges"`
	Settings       struct {
		TimeoutMs int `json:"timeout_ms,omitempty"`
		MaxSteps  int `json:"max_steps,omitempty"` // runaway guard (default 10000)
		// Variables are workflow-level defaults, available as $vars.* and
		// $workflow.variables.* (trigger/request values win).
		Variables map[string]any `json:"variables,omitempty"`
		// NoTraceData omits per-step input/output/config from execution traces.
		NoTraceData bool `json:"no_trace_data,omitempty"`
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
	return a.LoadWorkflow(def)
}

// LoadWorkflow validates and activates a workflow definition built in Go or
// decoded from any format (JSON, BCL, YAML...). HTTP/cron/interval/event
// triggers are registered immediately.
func (a *App) LoadWorkflow(def WorkflowDef) (*WorkflowDef, error) {
	if err := a.checkWorkflowAuthority(&def); err != nil {
		return nil, err
	}
	if err := a.validateWorkflow(&def); err != nil {
		return nil, err
	}
	a.wfMu.Lock()
	a.workflows[def.Name] = &def
	if a.wfTrig == nil {
		a.wfTrig = map[string]bool{}
	}
	a.wfMu.Unlock()
	// Triggers are registered once per (workflow, trigger); the handler looks
	// the current definition up at run time, so re-saving a workflow (editor)
	// takes effect immediately without duplicate routes/jobs, and a removed
	// trigger or workflow becomes inert.
	name := def.Name
	for _, tr := range def.Triggers {
		tr := tr
		key := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s", name, tr.Type, tr.Method, tr.Path, tr.Cron, tr.IntervalSec, tr.Event)
		a.wfMu.Lock()
		seen := a.wfTrig[key]
		a.wfTrig[key] = true
		a.wfMu.Unlock()
		if seen {
			continue
		}
		run := func(c Ctx) error {
			cur := a.workflowDef(name)
			if cur == nil {
				return Err(404, "workflow not found: "+name)
			}
			active := false
			for _, t := range cur.Triggers {
				if t == tr {
					active = true
					break
				}
			}
			if !active {
				return Err(404, "trigger removed from workflow "+name)
			}
			return a.executeWorkflowDef(c.(*ctx), cur)
		}
		switch tr.Type {
		case "schedule.cron":
			_ = a.Schedule(name, tr.Cron, run)
		case "schedule.interval":
			sec := tr.IntervalSec
			if sec <= 0 {
				sec = 60
			}
			a.Every(name, time.Duration(sec)*time.Second, run)
		case "event.emit":
			a.OnEvent(tr.Event, run)
		case "http.route", "http.webhook":
			method := tr.Method
			if method == "" {
				method = "POST"
			}
			a.Method(method, tr.Path, run)
		case "websocket", "ws":
			if tr.Event != "" {
				a.WSEventTrigger(tr.Path, tr.Event)
			} else {
				a.WebSocketTrigger(tr.Path, name)
			}
		case "sse", "event.sse":
			ev := tr.Event
			if ev == "" {
				ev = "*"
			}
			a.SSETrigger(tr.Path, ev)
		}
	}
	return &def, nil
}

// ValidateWorkflow checks a definition (node types, edges, loops, cycles)
// without activating it.
func (a *App) ValidateWorkflow(def WorkflowDef) error { return a.validateWorkflow(&def) }

// DeleteWorkflow removes a workflow; its triggers become inert.
func (a *App) DeleteWorkflow(name string) bool {
	a.wfMu.Lock()
	defer a.wfMu.Unlock()
	_, ok := a.workflows[name]
	delete(a.workflows, name)
	return ok
}

// RunWorkflow executes a loaded workflow by name using the given context.
func (a *App) RunWorkflow(name string, c Ctx) error {
	def := a.workflowDef(name)
	if def == nil {
		return Err(404, "workflow not found: "+name)
	}
	return a.executeWorkflowDef(c.(*ctx), def)
}

func (a *App) workflowDef(name string) *WorkflowDef {
	a.wfMu.RLock()
	defer a.wfMu.RUnlock()
	return a.workflows[name]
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
	_, err := buildGraph(def)
	return err
}

// nodeHandler resolves a JSON node type to a Handler, wrapped with
// the Kavach per-node grant check (no-op unless grants enforced).
func (a *App) nodeHandler(n NodeDef) (Handler, error) {
	h, err := a.nodeHandlerInner(n)
	if err != nil {
		return nil, err
	}
	return func(c Ctx) error {
		if err := a.authorizeNode(n); err != nil {
			return err
		}
		return h(c)
	}, nil
}

func (a *App) nodeHandlerInner(n NodeDef) (Handler, error) {
	cfg := n.Config
	getStr := func(k string) string { s, _ := cfg[k].(string); return s }
	if h, ok, err := a.flowNode(n); ok {
		return h, err
	}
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
		if token == "" {
			token = getStr("apiKey")
		}
		role := getStr("role")
		return func(c Ctx) error {
			// Fail closed: an auth.require with neither token nor
			// role configured must never silently pass (Kavach P0).
			if token == "" && role == "" {
				return Err(401, "auth.require misconfigured: no token or role")
			}
			if token != "" {
				got := strings.TrimPrefix(c.Get("Authorization"), "Bearer ")
				if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
					return Err(401, "unauthorized")
				}
			}
			if role != "" && !c.Principal().HasRole(role) {
				return Err(403, "role required")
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
	case "broker.publish", "queue.publish":
		queue, from, topic := getStr("queue"), getStr("from"), getStr("topic")
		if queue == "" {
			queue = "default"
		}
		staticPayload, hasStatic := n.Config["payload"]
		return func(c Ctx) error {
			var payload any
			switch {
			case from != "":
				payload = c.Var(from)
			case hasStatic:
				payload = staticPayload
			default:
				payload = c.JSONData()
			}
			var opts []PublishOption
			if topic != "" {
				opts = append(opts, WithBrokerTopic(topic))
			}
			return a.Publisher().Publish(c.Context(), queue, payload, opts...)
		}, nil
	case "event.emit":
		evName, from := getStr("event"), getStr("from")
		if evName == "" {
			evName = "workflow.event"
		}
		staticData, hasStatic := n.Config["data"]
		return func(c Ctx) error {
			var data any
			switch {
			case from != "":
				data = c.Var(from)
			case hasStatic:
				data = staticData
			default:
				data = c.JSONData()
			}
			a.Emit(evName, data)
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
	a.wfMu.RLock()
	defer a.wfMu.RUnlock()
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
