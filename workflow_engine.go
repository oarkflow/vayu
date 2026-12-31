package vayu

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Graph scheduler for JSON workflows.
//
// Supported topology (all expressed with NodeDef/EdgeDef, no code):
//
//	fan-out        a node with several outgoing edges starts every branch
//	               concurrently (inclusive gateway); edge conditions filter.
//	exclusive      node.edge_mode="first": only the first matching edge
//	               (by priority, then declaration order) is taken.
//	default edge   EdgeDef.Default=true is taken when no sibling edge was.
//	fan-in / join  node.join = any | all | n (join_count) | each.
//	               Dead-path elimination: a branch that was not taken marks
//	               its edges dead, so "all" never waits for a branch that
//	               can no longer arrive.
//	iterator       logic.iterator runs its item/body sub-graph once per item
//	               (sequential or parallel, optional batching), collects the
//	               results and then continues through its "done" port.
//	loops          logic.while (while / do-while) and logic.repeat (N times)
//	               run their body sub-graph on the shared context.
//	multi-port     a node may fire several ports at once ("a,b").
//	error edges    port "error"; per node retry / timeout / on_error.
//	stop / fail    logic.stop ends the run successfully, logic.error fails.
//	disabled       node.disabled passes data through without executing.
const (
	edgePending int8 = 0
	edgeFired   int8 = 1
	edgeDead    int8 = 2
)

const defaultMaxSteps = 10000

func isLoopType(t string) bool {
	return t == "logic.iterator" || t == "logic.while" || t == "logic.repeat"
}

func isBodyPort(p string) bool { return p == "item" || p == "body" }

// blockingNodeTypes may block for long periods; they run without holding the
// execution mutex so parallel branches are not serialized behind them.
var blockingNodeTypes = map[string]bool{
	"util.delay": true, "logic.wait": true, "logic.waitEvent": true,
	"api.httpCall": true, "http.request": true, "workflow.execute": true,
	"workflow.call": true, "email.send": true, "sql.query": true, "sql.exec": true,
}

// flowSignal lets a node (including blocking ones) choose its output
// port(s) without touching shared context state. Return it as the error.
type flowSignal struct{ port string }

func (f flowSignal) Error() string { return "flow signal: " + f.port }

// stopSignal ends the whole execution successfully.
type stopSignal struct{ msg string }

func (s stopSignal) Error() string { return "workflow stopped: " + s.msg }

type wfGraph struct {
	def   *WorkflowDef
	nodes map[string]*NodeDef
	out   map[string][]int // outgoing edge indexes, priority-sorted
	in    map[string][]int
	owner map[string]string // node -> owning loop node ("" = top level)
}

func buildGraph(def *WorkflowDef) (*wfGraph, error) {
	g := &wfGraph{def: def, nodes: map[string]*NodeDef{}, out: map[string][]int{},
		in: map[string][]int{}, owner: map[string]string{}}
	for i := range def.Nodes {
		n := &def.Nodes[i]
		if _, dup := g.nodes[n.Name]; dup {
			return nil, fmt.Errorf("vayu: duplicate node %q", n.Name)
		}
		g.nodes[n.Name] = n
	}
	for i, e := range def.Edges {
		if g.nodes[e.From] == nil || g.nodes[e.To] == nil {
			return nil, fmt.Errorf("vayu: edge %q -> %q references unknown node", e.From, e.To)
		}
		g.out[e.From] = append(g.out[e.From], i)
		g.in[e.To] = append(g.in[e.To], i)
	}
	for _, list := range g.out {
		l := list
		sort.SliceStable(l, func(i, j int) bool { return def.Edges[l[i]].Priority < def.Edges[l[j]].Priority })
	}
	// Cycle check.
	state := map[string]int{}
	var visit func(string) error
	visit = func(n string) error {
		switch state[n] {
		case 1:
			return fmt.Errorf("vayu: workflow %q has a cycle at node %q (use logic.while / logic.repeat / logic.iterator)", def.Name, n)
		case 2:
			return nil
		}
		state[n] = 1
		for _, ei := range g.out[n] {
			if err := visit(def.Edges[ei].To); err != nil {
				return err
			}
		}
		state[n] = 2
		return nil
	}
	for _, n := range def.Nodes {
		if err := visit(n.Name); err != nil {
			return nil, err
		}
	}
	// Loop body scoping.
	reach := func(starts []string) map[string]bool {
		seen := map[string]bool{}
		var walk func(string)
		walk = func(n string) {
			if seen[n] {
				return
			}
			seen[n] = true
			for _, ei := range g.out[n] {
				walk(def.Edges[ei].To)
			}
		}
		for _, s := range starts {
			walk(s)
		}
		return seen
	}
	bodySets := map[string]map[string]bool{}
	for _, n := range def.Nodes {
		if !isLoopType(n.Type) {
			continue
		}
		var body, rest []string
		for _, ei := range g.out[n.Name] {
			e := def.Edges[ei]
			if isBodyPort(e.Port) {
				body = append(body, e.To)
			} else {
				rest = append(rest, e.To)
			}
		}
		if len(body) == 0 {
			return nil, fmt.Errorf("vayu: loop node %q needs at least one edge on port \"item\"/\"body\"", n.Name)
		}
		bs := reach(body)
		for r := range reach(rest) {
			if bs[r] {
				return nil, fmt.Errorf("vayu: loop %q: node %q is reachable from both body and done branches", n.Name, r)
			}
		}
		bodySets[n.Name] = bs
	}
	for _, n := range def.Nodes {
		best := ""
		for l, bs := range bodySets {
			if bs[n.Name] && (best == "" || len(bs) < len(bodySets[best])) {
				best = l
			}
		}
		g.owner[n.Name] = best
	}
	for _, e := range def.Edges {
		if g.owner[e.From] == g.owner[e.To] {
			continue
		}
		if isLoopType(g.nodes[e.From].Type) && isBodyPort(e.Port) && g.owner[e.To] == e.From {
			continue
		}
		return nil, fmt.Errorf("vayu: edge %q -> %q crosses a loop boundary", e.From, e.To)
	}
	return g, nil
}

// wfShared is per-execution state shared by the top-level scope and all loop
// sub-scopes.
type wfShared struct {
	a        *App
	g        *wfGraph
	exec     *Execution
	id       int64
	execMu   sync.Mutex // serializes non-blocking handlers + shared ctx reads
	mu       sync.Mutex // guards exec.Steps
	steps    atomic.Int64
	maxSteps int64
	stopped  atomic.Bool
	respMu   sync.Mutex // guards the run context's response fields (node ctx merge)
	onceMu   sync.Mutex
	once     map[string]bool
	lineage  *lineageStore
	noTrace  bool
}

type wfScope struct {
	sh     *wfShared
	owner  string
	c      *ctx
	mu     sync.Mutex
	edge   []int8
	sched  map[string]bool
	ran    map[string]int
	wg     sync.WaitGroup
	err    error
	failed atomic.Bool

	// loop context for nodes executing in this scope ($loop / trace path)
	path     string
	index    int
	count    int
	item     any
	isolated bool // iterator body on a forked ctx: not part of run-level lineage
}

func newScope(sh *wfShared, owner string, c *ctx) *wfScope {
	return &wfScope{sh: sh, owner: owner, c: c, edge: make([]int8, len(sh.g.def.Edges)),
		sched: map[string]bool{}, ran: map[string]int{}}
}

func (sc *wfScope) fail(err error) {
	sc.mu.Lock()
	if sc.err == nil {
		sc.err = err
	}
	sc.mu.Unlock()
	sc.failed.Store(true)
}

// inScope reports whether edge ei participates in this scope's scheduling.
func (sc *wfScope) inScope(ei int) bool {
	g := sc.sh.g
	e := g.def.Edges[ei]
	if g.owner[e.From] == sc.owner && g.owner[e.To] == sc.owner {
		return true
	}
	// loop->body edges are pre-fired into the loop's own scope
	return sc.owner != "" && e.From == sc.owner && isBodyPort(e.Port)
}

func joinOf(n *NodeDef) (mode string, k int) {
	mode = strings.ToLower(n.Join)
	k = n.JoinCount
	if mode == "" {
		if n.Type == "logic.merge" || n.Type == "logic.fanIn" {
			if m, _ := n.Config["mode"].(string); m == "any" || m == "first" {
				return "any", 0
			}
			if v, ok := n.Config["count"].(float64); ok && v > 0 {
				return "n", int(v)
			}
			return "all", 0
		}
		return "any", 0
	}
	if mode == "n" && k <= 0 {
		k = 1
	}
	return mode, k
}

// run executes the scope to completion.
func (sc *wfScope) run() error {
	g := sc.sh.g
	var starts []string
	var prefired []string
	for _, n := range g.def.Nodes {
		if g.owner[n.Name] != sc.owner {
			continue
		}
		total := 0
		for _, ei := range g.in[n.Name] {
			if sc.inScope(ei) {
				total++
				if sc.owner != "" && g.def.Edges[ei].From == sc.owner {
					sc.edge[ei] = edgeFired
					prefired = append(prefired, n.Name)
				}
			}
		}
		if total == 0 {
			starts = append(starts, n.Name)
		}
	}
	sort.Strings(starts)
	for _, n := range starts {
		sc.schedule(n, false)
	}
	for _, n := range prefired {
		sc.arrive(n)
	}
	sc.wg.Wait()
	return sc.err
}

func (sc *wfScope) schedule(name string, skip bool) {
	sc.wg.Add(1)
	go func() {
		defer sc.wg.Done()
		sc.exec(name, skip)
	}()
}

// arrive re-evaluates the join condition of name after one of its incoming
// edges resolved.
func (sc *wfScope) arrive(name string) {
	g := sc.sh.g
	n := g.nodes[name]
	mode, k := joinOf(n)
	sc.mu.Lock()
	fired, dead, total := 0, 0, 0
	for _, ei := range g.in[name] {
		if !sc.inScope(ei) {
			continue
		}
		total++
		switch sc.edge[ei] {
		case edgeFired:
			fired++
		case edgeDead:
			dead++
		}
	}
	if sc.sched[name] && mode != "each" {
		sc.mu.Unlock()
		return
	}
	action := 0 // 0 wait, 1 run, 2 skip
	switch mode {
	case "all":
		if fired+dead == total {
			action = 1
			if fired == 0 {
				action = 2
			}
		}
	case "n":
		if fired >= k {
			action = 1
		} else if fired+dead == total {
			action = 2
		}
	case "each":
		if fired > sc.ran[name] {
			sc.ran[name]++
			action = 1
		} else if fired == 0 && dead == total && !sc.sched[name] {
			action = 2
		}
	default: // any
		if fired >= 1 {
			action = 1
		} else if dead == total {
			action = 2
		}
	}
	if action == 0 {
		sc.mu.Unlock()
		return
	}
	if action == 2 && n.AlwaysRun {
		action = 1 // cleanup node runs even when every inbound branch is dead
	}
	if mode != "each" || action == 2 {
		sc.sched[name] = true
	}
	sc.mu.Unlock()
	sc.schedule(name, action == 2)
}

// resolve marks the node's outgoing in-scope edges fired/dead and wakes the
// targets. taken is the set of edge indexes to fire.
func (sc *wfScope) resolve(name string, taken map[int]bool) {
	g := sc.sh.g
	var targets []string
	sc.mu.Lock()
	for _, ei := range g.out[name] {
		if !sc.inScope(ei) {
			continue
		}
		if taken[ei] {
			sc.edge[ei] = edgeFired
		} else {
			sc.edge[ei] = edgeDead
		}
		targets = append(targets, g.def.Edges[ei].To)
	}
	sc.mu.Unlock()
	for _, t := range targets {
		sc.arrive(t)
	}
}

func portMatches(edgePort string, ports []string) bool {
	if edgePort == "" {
		edgePort = "main"
	}
	for _, p := range ports {
		if p == edgePort {
			return true
		}
		// loop completion is "done"; plain main edges also follow it
		if p == "done" && edgePort == "main" {
			return true
		}
	}
	return false
}

// selectEdges picks which outgoing edges fire for the given output ports.
func (sc *wfScope) selectEdges(n *NodeDef, ports []string, rec *nodeRec) (map[int]bool, error) {
	g := sc.sh.g
	taken := map[int]bool{}
	var cands []int
	for _, ei := range g.out[n.Name] {
		if sc.inScope(ei) && portMatches(g.def.Edges[ei].Port, ports) {
			cands = append(cands, ei)
		}
	}
	if len(cands) == 0 {
		// Fallback: "default" port edges catch unmatched switch values.
		for _, ei := range g.out[n.Name] {
			if sc.inScope(ei) && g.def.Edges[ei].Port == "default" {
				cands = append(cands, ei)
			}
		}
	}
	first := strings.EqualFold(n.EdgeMode, "first")
	matched := false
	var defaults []int
	for _, ei := range cands {
		e := g.def.Edges[ei]
		if e.Default {
			defaults = append(defaults, ei)
			continue
		}
		if e.Condition != "" {
			ec, _ := sc.nodeCtx(rec)
			sc.sh.execMu.Lock()
			ok, err := EvalCondition(ec, e.Condition)
			sc.sh.execMu.Unlock()
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		taken[ei] = true
		matched = true
		if first {
			break
		}
	}
	if !matched {
		for _, ei := range defaults {
			taken[ei] = true
			if first {
				break
			}
		}
	}
	return taken, nil
}

// recordSkip adds a "skipped" step (with the reason) so traces show where
// data did not flow.
func (sc *wfScope) recordSkip(n *NodeDef, reason string) {
	sh := sc.sh
	tr := StepTrace{Name: n.Name, Status: "skipped", Type: n.Type, Reason: reason, Path: sc.path, StartedAt: time.Now(), Seq: sh.steps.Load()}
	sh.mu.Lock()
	sh.exec.Steps = append(sh.exec.Steps, tr)
	sh.mu.Unlock()
	if prev, ok := sc.c.Output(n.Name).(map[string]any); !ok || prev == nil {
		sc.c.Output(n.Name, map[string]any{"status": "skipped", "reason": reason})
	}
}

// newRec builds the node-scoped record: who fed this step and from where.
func (sc *wfScope) newRec(n *NodeDef, seq int64) *nodeRec {
	g := sc.sh.g
	rec := &nodeRec{name: n.Name, typ: n.Type, path: sc.path, seq: seq, index: sc.index, count: sc.count,
		item: sc.item, cfg: n.Config, attempt: 1}
	sc.mu.Lock()
	seen := map[string]bool{}
	for _, ei := range g.in[n.Name] {
		if sc.inScope(ei) && sc.edge[ei] == edgeFired {
			f := g.def.Edges[ei].From
			if !seen[f] {
				seen[f] = true
				rec.from = append(rec.from, f)
			}
		}
	}
	sc.mu.Unlock()
	prev := map[string]any{}
	names := make([]any, 0, len(rec.from))
	for i, f := range rec.from {
		names = append(names, f)
		var entry map[string]any
		if f == sc.owner && sc.owner != "" {
			entry = map[string]any{"port": "item", "status": "running", "output": sc.item}
		} else if m, ok := sc.c.Output(f).(map[string]any); ok {
			entry = make(map[string]any, len(m))
			for k, v := range m {
				entry[k] = v
			}
		}
		if entry == nil {
			entry = map[string]any{}
		}
		prev[f] = entry
		if i == 0 {
			prev["node"] = f
			for _, k := range []string{"port", "status", "output", "data"} {
				if v, ok := entry[k]; ok {
					prev[k] = v
				}
			}
		}
	}
	prev["nodes"] = names
	rec.prev = prev
	return rec
}

func (sc *wfScope) exec(name string, skip bool) {
	sh := sc.sh
	n := sh.g.nodes[name]
	if skip {
		sc.recordSkip(n, "no active input (upstream branch not taken)")
		sc.resolve(name, nil)
		return
	}
	if (sc.failed.Load() || sh.stopped.Load()) && !n.AlwaysRun {
		sc.recordSkip(n, "run aborted")
		sc.resolve(name, nil)
		return
	}
	if err := sc.c.Context().Err(); err != nil {
		sc.fail(err)
		sc.resolve(name, nil)
		return
	}
	seq := sh.steps.Add(1)
	if seq > sh.maxSteps {
		sc.fail(fmt.Errorf("vayu: workflow %q exceeded max steps (%d)", sh.g.def.Name, sh.maxSteps))
		sc.resolve(name, nil)
		return
	}
	rec := sc.newRec(n, seq)
	var (
		ports  = []string{"main"}
		runErr error
		nstart = time.Now()
		pinned bool
	)
	// node-based execution config: once / run_if / inputs mapping
	if n.Once {
		sh.onceMu.Lock()
		done := sh.once[name]
		sh.once[name] = true
		sh.onceMu.Unlock()
		if done {
			sc.recordSkip(n, "once: already executed in this run")
			sc.resolve(name, nil)
			return
		}
	}
	if n.RunIf != "" {
		ec, _ := sc.nodeCtx(rec)
		sh.execMu.Lock()
		ok, err := EvalCondition(ec, n.RunIf)
		sh.execMu.Unlock()
		if err != nil {
			runErr = fmt.Errorf("run_if: %w", err)
		} else if !ok {
			sc.recordSkip(n, "run_if is false")
			sc.resolve(name, nil)
			return
		}
	}
	if runErr == nil && len(n.Inputs) > 0 {
		ec, _ := sc.nodeCtx(rec)
		keys := make([]string, 0, len(n.Inputs))
		for k := range n.Inputs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		rec.inputs = map[string]any{}
		for _, k := range keys {
			val := n.Inputs[k]
			if s, ok := val.(string); ok && containsTemplate(s) {
				sh.execMu.Lock()
				v, err := EvalTemplate(ec, s)
				sh.execMu.Unlock()
				if err != nil {
					runErr = fmt.Errorf("inputs.%s: %w", k, err)
					break
				}
				val = v
			}
			rec.inputs[k] = val
			sc.c.Var(k, val) // wire the value in as a variable for the node
			if !sc.isolated {
				sh.lineage.set(k, name, sc.path, seq) // lineage: wired in for this node
			}
		}
	}
	if runErr == nil {
		switch {
		case n.Disabled:
			// pass-through
		case n.Pinned != nil:
			pinned = true
			pc, _ := sc.nodeCtx(rec)
			for k, v := range n.Pinned {
				pc.Var(k, v)
			}
		case func() bool { s, _ := sc.c.locals["resume_skip"].(map[string]bool); return s[name] }():
			// durable resume: already completed in a previous execution
		case isLoopType(n.Type):
			var p string
			p, runErr = sc.runLoop(n, rec)
			if p != "" {
				ports = []string{p}
			}
		default:
			nd := *n
			if n.Type == "logic.merge" || n.Type == "logic.fanIn" {
				cfg := make(map[string]any, len(n.Config)+1)
				for k, v := range n.Config {
					cfg[k] = v
				}
				var srcs []string
				for _, ei := range sh.g.in[name] {
					srcs = append(srcs, sh.g.def.Edges[ei].From)
				}
				cfg["_sources"] = srcs
				nd.Config = cfg
			}
			h, err := sh.a.nodeHandler(nd)
			if err != nil {
				runErr = err
			} else {
				var p string
				p, runErr = sc.call(n, h, rec)
				if p != "" {
					ports = strings.Split(p, ",")
				}
			}
		}
	}
	var stop stopSignal
	if errors.As(runErr, &stop) {
		sh.stopped.Store(true)
		runErr = nil
	}
	handled := false
	if runErr != nil {
		ec, _ := sc.nodeCtx(rec)
		ec.Var("error", runErr.Error())
		ec.Var("error_node", name)
		switch strings.ToLower(n.OnError) {
		case "continue", "ignore":
			ports, handled = []string{"main"}, true
		default:
			ports = []string{"error"}
		}
	}
	status := "succeeded"
	if runErr != nil {
		status = "failed"
	}
	writes := rec.takeWrites()
	if !sc.isolated {
		for k := range writes {
			sh.lineage.set(k, name, sc.path, seq)
		}
	}
	sh.a.journalWrite(journalEvent{Type: "step", ID: sh.id, Workflow: sh.g.def.Name,
		Status: status, Error: name,
		Vars: sc.c.snapVars(), Outputs: sc.c.snapOutputs()})

	// $node.<name>.* record: port, status, output (+ everything it wrote)
	out := map[string]any{"port": strings.Join(ports, ","), "status": status, "step": float64(seq), "path": sc.path}
	switch {
	case n.Output != "":
		out["output"] = sc.c.Var(n.Output)
	default:
		if to, _ := n.Config["to"].(string); to != "" {
			out["output"] = sc.c.Var(to)
		} else if len(writes) > 0 {
			out["output"] = writes
		}
	}
	if len(writes) > 0 {
		out["data"] = writes
	}
	if runErr != nil {
		out["error"] = runErr.Error()
	}
	if prev, ok := sc.c.Output(name).(map[string]any); !ok || prev == nil {
		sc.c.Output(name, out)
	} else {
		sc.c.stateMu.Lock()
		for k, v := range out {
			prev[k] = v
		}
		sc.c.stateMu.Unlock()
	}

	tr := StepTrace{Name: name, Status: status, DurationMs: float64(time.Since(nstart).Microseconds()) / 1000,
		Seq: seq, Type: n.Type, Port: strings.Join(ports, ","), Attempt: rec.attempt, Path: sc.path,
		From: rec.from, StartedAt: nstart, Pinned: pinned}
	if runErr != nil {
		tr.Error = runErr.Error()
	}
	if !sh.noTrace {
		if cfg, ok := sh.a.wfSecurity(); ok && !cfg.TraceData {
			// Kavach: trace values redacted by default when
			// workflow security is configured (keys kept for
			// debugging shape); TraceData opts back in explicitly.
			tr.Input = redactTraceValues(rec.from)
			tr.Mapped = redactMapValues(rec.inputs)
			tr.Output = redactMapValues(writes)
			tr.Config = redactMapValues(n.Config)
		} else {
			if len(rec.from) > 0 {
				tr.Input = map[string]any{}
				for _, f := range rec.from {
					if m, ok := rec.prev[f].(map[string]any); ok {
						tr.Input[f] = clipValue(m["output"])
					}
				}
			}
			tr.Mapped = clipMap(rec.inputs)
			tr.Output = clipMap(writes)
			tr.Config = clipMap(n.Config)
		}
	}
	sh.mu.Lock()
	sh.exec.Steps = append(sh.exec.Steps, tr)
	sh.mu.Unlock()

	taken, err := sc.selectEdges(n, ports, rec)
	if err != nil {
		sc.fail(err)
		sc.resolve(name, nil)
		return
	}
	if runErr != nil && !handled && len(taken) == 0 {
		sc.fail(runErr) // unhandled error
		sc.resolve(name, nil)
		return
	}
	sc.resolve(name, taken)
}

// call runs one node handler with retry/timeout. Returns the output port(s).
func (sc *wfScope) call(n *NodeDef, h Handler, rec *nodeRec) (string, error) {
	attempts := 1 + n.Retry
	delay := time.Duration(n.RetryDelayMs) * time.Millisecond
	var port string
	var err error
	for i := 0; i < attempts; i++ {
		rec.attempt = i + 1
		rec.takeWrites() // only the successful (last) attempt's writes count
		port, err = sc.callOnce(n, h, rec)
		var fs flowSignal
		if errors.As(err, &fs) {
			return fs.port, nil
		}
		if err == nil {
			return port, nil
		}
		var st stopSignal
		if errors.As(err, &st) {
			return "", err
		}
		if i < attempts-1 {
			select {
			case <-time.After(delay):
			case <-sc.c.Context().Done():
				return "", sc.c.Context().Err()
			}
			if n.RetryBackoff > 1 {
				delay = time.Duration(float64(delay) * n.RetryBackoff)
			}
		}
	}
	return "", err
}

func (sc *wfScope) callOnce(n *NodeDef, h Handler, rec *nodeRec) (string, error) {
	sh := sc.sh
	run := func() (string, error) {
		nc, merge := sc.nodeCtx(rec)
		defer merge()
		if blockingNodeTypes[n.Type] {
			err := h(nc)
			return "", err
		}
		sh.execMu.Lock()
		defer sh.execMu.Unlock()
		err := h(nc)
		return nc.flowPort, err
	}
	if n.TimeoutMs <= 0 {
		return run()
	}
	type res struct {
		p   string
		err error
	}
	ch := make(chan res, 1)
	go func() { p, err := run(); ch <- res{p, err} }()
	select {
	case r := <-ch:
		return r.p, r.err
	case <-time.After(time.Duration(n.TimeoutMs) * time.Millisecond):
		return "", Err(504, "node "+n.Name+" timeout")
	}
}

// ---- loops ----

func cfgInt(cfg map[string]any, k string, def int) int {
	if v, ok := cfg[k].(float64); ok {
		return int(v)
	}
	return def
}

func cfgStr(cfg map[string]any, k string) string { s, _ := cfg[k].(string); return s }

// fork returns an isolated copy of the context (own vars/outputs/locals).
func (c *ctx) fork() *ctx {
	c.stateMu.Lock()
	nc := *c
	nc.vars = make(map[string]any, len(c.vars)+2)
	for k, v := range c.vars {
		nc.vars[k] = v
	}
	nc.outputs = make(map[string]any, len(c.outputs))
	for k, v := range c.outputs {
		nc.outputs[k] = v
	}
	nc.locals = make(map[string]any, len(c.locals)+2)
	for k, v := range c.locals {
		nc.locals[k] = v
	}
	c.stateMu.Unlock()
	nc.stateMu = &sync.Mutex{}
	nc.flowPort = "main"
	return &nc
}

func (sc *wfScope) loopItems(n *NodeDef) ([]any, error) {
	if raw, ok := n.Config["items"]; ok {
		switch v := raw.(type) {
		case []any:
			return v, nil
		case string:
			sc.sh.execMu.Lock()
			val, err := EvalTemplate(sc.c, v)
			sc.sh.execMu.Unlock()
			if err != nil {
				return nil, err
			}
			if l, ok := val.([]any); ok {
				return l, nil
			}
			return nil, nil
		}
	}
	from := cfgStr(n.Config, "from")
	if from == "" {
		from = "items"
	}
	switch v := sc.c.Var(from).(type) {
	case []any:
		return v, nil
	case []string:
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = s
		}
		return out, nil
	case map[string]any: // iterate entries as {key,value}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]any, 0, len(v))
		for _, k := range keys {
			out = append(out, map[string]any{"key": k, "value": v[k]})
		}
		return out, nil
	}
	return nil, nil
}

func (sc *wfScope) runBody(owner string, c *ctx, label string, idx, count int, item any, isolated bool) error {
	sub := newScope(sc.sh, owner, c)
	sub.path = label
	sub.index, sub.count, sub.item = idx, count, item
	sub.isolated = isolated || sc.isolated
	return sub.run()
}

func (sc *wfScope) bodyLabel(n *NodeDef, i int) string {
	l := fmt.Sprintf("%s[%d]", n.Name, i)
	if sc.path != "" {
		return sc.path + "/" + l
	}
	return l
}

func (sc *wfScope) runLoop(n *NodeDef, rec *nodeRec) (string, error) {
	switch n.Type {
	case "logic.iterator":
		return "done", sc.runIterator(n, rec)
	default:
		return "done", sc.runWhile(n, rec)
	}
}

func (sc *wfScope) runIterator(n *NodeDef, rec *nodeRec) error {
	items, err := sc.loopItems(n)
	if err != nil {
		return err
	}
	if size := cfgInt(n.Config, "batch_size", 0); size > 1 {
		var batches []any
		for i := 0; i < len(items); i += size {
			end := i + size
			if end > len(items) {
				end = len(items)
			}
			batches = append(batches, items[i:end])
		}
		items = batches
	}
	collect := cfgStr(n.Config, "collect")
	if collect == "" {
		collect = "result"
	}
	to := cfgStr(n.Config, "to")
	if to == "" {
		to = "results"
	}
	continueOnErr := cfgStr(n.Config, "on_item_error") == "continue"
	conc := 1
	if cfgStr(n.Config, "mode") == "parallel" {
		conc = cfgInt(n.Config, "concurrency", 4)
		if conc < 1 {
			conc = 1
		}
	}
	results := make([]any, len(items))
	errs := make([]any, len(items))
	var failed atomic.Bool
	var firstErr error
	var errMu sync.Mutex
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, item := range items {
		if failed.Load() && !continueOnErr {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, item any) {
			defer wg.Done()
			defer func() { <-sem }()
			if failed.Load() && !continueOnErr {
				return
			}
			fc := sc.c.fork()
			fc.locals["item"] = item
			fc.locals["index"] = float64(i)
			fc.vars["item"] = item
			fc.vars["index"] = float64(i)
			if berr := sc.runBody(n.Name, fc, sc.bodyLabel(n, i), i, len(items), item, true); berr != nil {
				errs[i] = berr.Error()
				if !continueOnErr {
					errMu.Lock()
					if firstErr == nil {
						firstErr = berr
					}
					errMu.Unlock()
					failed.Store(true)
				}
				return
			}
			results[i] = fc.Var(collect)
		}(i, item)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	rc, _ := sc.nodeCtx(rec)
	rc.Var(to, results)
	rc.Var(to+"_errors", errs)
	rc.Var("count", float64(len(items)))
	return nil
}

func (sc *wfScope) runWhile(n *NodeDef, rec *nodeRec) error {
	rc, _ := sc.nodeCtx(rec)
	maxIter := cfgInt(n.Config, "max_iterations", 1000)
	cond := cfgStr(n.Config, "condition")
	doWhile := n.Config["do_while"] == true
	count := cfgInt(n.Config, "count", 0)
	repeat := n.Type == "logic.repeat"
	i := 0
	for ; i < maxIter; i++ {
		if repeat {
			if i >= count {
				break
			}
		} else if !(doWhile && i == 0) {
			sc.sh.execMu.Lock()
			ok, err := EvalCondition(sc.c, cond)
			sc.sh.execMu.Unlock()
			if err != nil {
				return err
			}
			if !ok {
				break
			}
		}
		rc.Var("index", float64(i))
		sc.c.Locals("index", float64(i))
		if err := sc.runBody(n.Name, sc.c, sc.bodyLabel(n, i), i, count, nil, false); err != nil {
			return err
		}
		if sc.sh.stopped.Load() {
			break
		}
	}
	if i >= maxIter && !repeat {
		if n.Config["on_limit"] == "stop" {
			rc.Var("loop_limit_reached", true)
		} else {
			return fmt.Errorf("vayu: loop %q exceeded max_iterations (%d)", n.Name, maxIter)
		}
	}
	rc.Var("iterations", float64(i))
	return nil
}

// ---- entry point ----

func (a *App) executeWorkflowDef(c *ctx, def *WorkflowDef) error {
	if err := a.checkWorkflowAuthority(def); err != nil {
		return err
	}
	id := atomic.AddInt64(&a.execSeq, 1)
	exec := &Execution{ID: id, Workflow: def.Name, Status: "running", StartedAt: time.Now(), Input: append([]byte{}, c.body...)}
	a.journalWrite(journalEvent{Type: "started", ID: id, Workflow: def.Name})
	start := time.Now()
	if c.stateMu == nil {
		c.stateMu = &sync.Mutex{}
	}
	c.stateMu.Lock()
	if c.vars == nil {
		c.vars = map[string]any{}
	}
	if c.outputs == nil {
		c.outputs = map[string]any{}
	}
	if c.locals == nil {
		c.locals = map[string]any{}
	}
	// context available to expressions: $execution / $workflow / $lineage
	lin := newLineage()
	c.locals["_lineage"] = lin
	c.locals["_exec"] = map[string]any{"id": float64(id), "workflow": def.Name, "started_at": exec.StartedAt.UTC().Format(time.RFC3339Nano)}
	wvars := map[string]any{}
	for k, v := range def.Settings.Variables {
		wvars[k] = v
		if _, set := c.vars[k]; !set {
			c.vars[k] = v
			lin.set(k, "settings", "", 0)
		}
	}
	for k := range c.vars {
		if _, ok := lin.m[k]; !ok {
			lin.set(k, "trigger", "", 0)
		}
	}
	c.locals["_workflow"] = map[string]any{"name": def.Name, "version": float64(def.Version), "variables": wvars}
	c.stateMu.Unlock()
	_ = c.JSONData() // parse the trigger payload once, before nodes get private copies

	var err error
	var cancel context.CancelFunc
	if c.reqCtx == nil {
		c.reqCtx = context.Background()
	}
	if def.Settings.TimeoutMs > 0 {
		orig := c.reqCtx
		var tctx context.Context
		tctx, cancel = context.WithTimeout(orig, time.Duration(def.Settings.TimeoutMs)*time.Millisecond)
		c.reqCtx = tctx
		defer func() { cancel(); c.reqCtx = orig }()
	}
	g, gerr := buildGraph(def)
	if gerr != nil {
		err = gerr
	} else {
		sh := &wfShared{a: a, g: g, exec: exec, id: id, maxSteps: int64(def.Settings.MaxSteps),
			once: map[string]bool{}, lineage: lin, noTrace: def.Settings.NoTraceData}
		if sh.maxSteps <= 0 {
			sh.maxSteps = defaultMaxSteps
		}
		err = newScope(sh, "", c).run()
		if err == nil && def.Settings.TimeoutMs > 0 && c.reqCtx.Err() != nil {
			err = Err(504, "workflow timeout")
		}
	}
	exec.DurationMs = float64(time.Since(start).Microseconds()) / 1000
	if !def.Settings.NoTraceData {
		if cfg, ok := a.wfSecurity(); ok && !cfg.TraceData {
			exec.Vars = redactMapValues(c.snapVars())
			exec.Input = nil // trigger payload is input data
		} else {
			exec.Vars = clipMap(c.snapVars())
		}
	}
	exec.Lineage = lin.nodes()
	sort.SliceStable(exec.Steps, func(i, j int) bool { return exec.Steps[i].Seq < exec.Steps[j].Seq })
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

func (c *ctx) snapVars() map[string]any {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return snapshotMap(c.vars)
}

func (c *ctx) snapOutputs() map[string]any {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return snapshotMap(c.outputs)
}
