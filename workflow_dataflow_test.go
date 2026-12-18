package vayu

import (
	"fmt"
	"strings"
	"testing"
)

func lastExec(app *App) *Execution {
	ex := app.Executions()
	return ex[len(ex)-1]
}

func stepsOf(ex *Execution, name string) []StepTrace {
	var out []StepTrace
	for _, s := range ex.Steps {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

// Each step records who fed it, what it received and exactly what it wrote;
// lineage says which node produced every variable.
func TestDataFlowTraceAndLineage(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"df","nodes":[
	 {"name":"seed","type":"data.set","config":{"base":10}},
	 {"name":"calc","type":"data.transform","config":{"double":"{{ $vars.base * 2 }}","to":"double"}},
	 {"name":"who","type":"data.transform","config":{
	    "prevNode":"{{ $prev.node }}","prevPort":"{{ $prev.port }}","me":"{{ $self.name }}","kind":"{{ $self.type }}",
	    "upstream":"{{ $node.calc.output }}","exec":"{{ $execution.id }}","wf":"{{ $workflow.name }}",
	    "origin":"{{ $lineage.double.node }}","trig":"{{ $input.x }}"}}],
	 "edges":[{"from":"seed","to":"calc"},{"from":"calc","to":"who"}]}`, map[string]any{"x": "hello"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"prevNode": "calc", "prevPort": "main", "me": "who", "kind": "data.transform",
		"upstream": 20.0, "wf": "df", "origin": "calc"}
	for k, v := range want {
		if got := c.Var(k); got != v {
			t.Errorf("%s = %v (%T), want %v", k, got, got, v)
		}
	}
	if c.Var("exec") == nil {
		t.Error("$execution.id missing")
	}
	ex := lastExec(app)
	calc := stepsOf(ex, "calc")[0]
	if calc.Type != "data.transform" || len(calc.From) != 1 || calc.From[0] != "seed" ||
		calc.Output["double"] != 20.0 || calc.Port != "main" || calc.Attempt != 1 {
		t.Errorf("calc step: %+v", calc)
	}
	if ex.Lineage["base"] != "seed" || ex.Lineage["double"] != "calc" || ex.Lineage["prevNode"] != "who" {
		t.Errorf("lineage: %v", ex.Lineage)
	}
	if ex.Steps[0].Name != "seed" || ex.Steps[2].Name != "who" {
		t.Errorf("steps not in execution order: %+v", ex.Steps)
	}
}

// Parallel branches must not mix up their writes.
func TestParallelWriteAttribution(t *testing.T) {
	app := New()
	_, err := runWF(t, app, `{"name":"par","nodes":[
	 {"name":"s","type":"logic.fanOut"},
	 {"name":"a","type":"data.set","config":{"fromA":1}},
	 {"name":"b","type":"data.set","config":{"fromB":2}},
	 {"name":"d","type":"util.delay","config":{"ms":20}}],
	 "edges":[{"from":"s","to":"a"},{"from":"s","to":"b"},{"from":"s","to":"d"}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	ex := lastExec(app)
	a, b, d := stepsOf(ex, "a")[0], stepsOf(ex, "b")[0], stepsOf(ex, "d")[0]
	if len(a.Output) != 1 || a.Output["fromA"] == nil || len(b.Output) != 1 || b.Output["fromB"] == nil || len(d.Output) != 0 {
		t.Errorf("attribution leaked: a=%v b=%v d=%v", a.Output, b.Output, d.Output)
	}
	if ex.Lineage["fromA"] != "a" || ex.Lineage["fromB"] != "b" {
		t.Errorf("lineage %v", ex.Lineage)
	}
}

func TestLoopPathsAndLoopContext(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"lp","nodes":[
	 {"name":"each","type":"logic.iterator","config":{"from":"nums","to":"out"}},
	 {"name":"body","type":"text.template","config":{"template":"{{ $loop.index }}:{{ $loop.count }}:{{ $item }}","to":"result"}}],
	 "edges":[{"from":"each","port":"item","to":"body"}]}`, map[string]any{"nums": []any{"a", "b", "c"}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := c.Var("out").([]any)
	if len(out) != 3 || fmt.Sprint(out[2]) != "2:3:c" {
		t.Fatalf("loop ctx: %v", out)
	}
	paths := map[string]bool{}
	for _, s := range stepsOf(lastExec(app), "body") {
		paths[s.Path] = true
	}
	for _, p := range []string{"each[0]", "each[1]", "each[2]"} {
		if !paths[p] {
			t.Errorf("missing path %s in %v", p, paths)
		}
	}
}

func TestNodeExecutionConfig(t *testing.T) {
	app := New()
	runs := 0
	app.RegisterNode("count", func(c Ctx) error { runs++; return nil })
	c, err := runWF(t, app, `{"name":"cfg","settings":{"variables":{"region":"eu","limit":3}},"nodes":[
	 {"name":"seed","type":"data.set","config":{"n":5}},
	 {"name":"guarded","type":"data.set","run_if":"{{ $vars.n > 100 }}","config":{"ranGuarded":true}},
	 {"name":"mapped","type":"data.set","inputs":{"doubled":"{{ $vars.n * 2 }}","tag":"fixed"},"config":{"after":"{{ 1 }}"}},
	 {"name":"pin","type":"http.request","pinned":{"status":200,"body":"from-pin"}},
	 {"name":"once","type":"count","once":true,"join":"each"},
	 {"name":"x1","type":"util.noop"},{"name":"x2","type":"util.noop"},
	 {"name":"boom","type":"logic.error","config":{"message":"bad"},"on_error":"continue"},
	 {"name":"cleanup","type":"data.set","always_run":true,"config":{"cleaned":true}}],
	 "edges":[{"from":"seed","to":"guarded"},{"from":"seed","to":"mapped"},{"from":"mapped","to":"pin"},
	  {"from":"seed","to":"x1"},{"from":"seed","to":"x2"},{"from":"x1","to":"once"},{"from":"x2","to":"once"},
	  {"from":"seed","to":"boom"},{"from":"guarded","to":"cleanup"}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Var("ranGuarded") != nil {
		t.Error("run_if false should skip the node")
	}
	if c.Var("doubled") != 10.0 || c.Var("tag") != "fixed" {
		t.Errorf("inputs mapping: doubled=%v tag=%v", c.Var("doubled"), c.Var("tag"))
	}
	if c.Var("region") != "eu" || c.Var("limit") != 3.0 {
		t.Errorf("settings.variables: %v %v", c.Var("region"), c.Var("limit"))
	}
	if c.Var("body") != "from-pin" {
		t.Errorf("pinned output: %v", c.Var("body"))
	}
	if runs != 1 {
		t.Errorf("once node ran %d times", runs)
	}
	if c.Var("cleaned") != true {
		t.Error("always_run cleanup should run although its only inbound branch is dead")
	}
	ex := lastExec(app)
	g := stepsOf(ex, "guarded")[0]
	if g.Status != "skipped" || !strings.Contains(g.Reason, "run_if") {
		t.Errorf("guarded step: %+v", g)
	}
	if p := stepsOf(ex, "pin")[0]; !p.Pinned || p.Output["body"] != "from-pin" {
		t.Errorf("pinned step: %+v", p)
	}
	if m := stepsOf(ex, "mapped")[0]; m.Mapped["doubled"] != 10.0 {
		t.Errorf("mapped trace: %+v", m.Mapped)
	}
	if b := stepsOf(ex, "boom")[0]; b.Status != "failed" || c.Var("error") == nil {
		t.Errorf("on_error continue: %+v", b)
	}
	if ex.Lineage["doubled"] != "mapped" {
		t.Errorf("mapped input lineage: %v", ex.Lineage["doubled"])
	}
	if ex.Lineage["region"] != "settings" {
		t.Errorf("lineage of settings var: %v", ex.Lineage["region"])
	}
}

func TestTraceRedactsSecretsAndNoTraceData(t *testing.T) {
	app := New()
	_, err := runWF(t, app, `{"name":"sec","nodes":[{"name":"a","type":"data.set","config":{"apiToken":"s3cr3t","name":"x"}}],"edges":[]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := stepsOf(lastExec(app), "a")[0]
	if a.Output["apiToken"] != "***" || a.Config["apiToken"] != "***" || a.Output["name"] != "x" {
		t.Errorf("redaction: out=%v cfg=%v", a.Output, a.Config)
	}
	app2 := New()
	_, _ = runWF(t, app2, `{"name":"nt","settings":{"no_trace_data":true},"nodes":[{"name":"a","type":"data.set","config":{"k":1}}],"edges":[]}`, nil)
	if s := stepsOf(lastExec(app2), "a")[0]; s.Output != nil || s.Config != nil || lastExec(app2).Vars != nil {
		t.Errorf("no_trace_data still recorded data: %+v", s)
	}
}
