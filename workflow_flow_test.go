package vayu

import (
	"fmt"
	"testing"
	"time"
)

func runWF(t *testing.T, app *App, js string, vars map[string]any) (*ctx, error) {
	t.Helper()
	var def WorkflowDef
	if _, err := app.LoadWorkflowJSON([]byte(js)); err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, w := range app.Workflows() {
		def = *w
	}
	c := newCtx(app)
	for k, v := range vars {
		c.Var(k, v)
	}
	err := app.executeWorkflowDef(c, &def)
	return c, err
}

func TestIteratorParallelCollects(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"it","nodes":[
	 {"name":"loop","type":"logic.iterator","config":{"from":"nums","mode":"parallel","concurrency":3,"to":"out"}},
	 {"name":"dbl","type":"data.transform","config":{"result":"{{ $item * 2 }}"}},
	 {"name":"after","type":"data.set","config":{"finished":true}}],
	 "edges":[{"from":"loop","port":"item","to":"dbl"},{"from":"loop","port":"done","to":"after"}]}`,
		map[string]any{"nums": []any{1.0, 2.0, 3.0, 4.0}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := c.Var("out").([]any)
	if len(out) != 4 || out[0] != 2.0 || out[3] != 8.0 {
		t.Fatalf("out=%v", out)
	}
	if c.Var("finished") != true {
		t.Fatal("done port did not fire")
	}
}

func TestWhileAndRepeat(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"w","nodes":[
	 {"name":"init","type":"data.set","config":{"n":0}},
	 {"name":"loop","type":"logic.while","config":{"condition":"{{ $vars.n < 3 }}","max_iterations":10}},
	 {"name":"inc","type":"data.transform","config":{"n":"{{ $vars.n + 1 }}"}}],
	 "edges":[{"from":"init","to":"loop"},{"from":"loop","port":"body","to":"inc"}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Var("n") != 3.0 || c.Var("iterations") != 3.0 {
		t.Fatalf("n=%v it=%v", c.Var("n"), c.Var("iterations"))
	}
	app2 := New()
	_, err = runWF(t, app2, `{"name":"w2","nodes":[
	 {"name":"loop","type":"logic.while","config":{"condition":"{{ true }}","max_iterations":5}},
	 {"name":"x","type":"util.noop"}],
	 "edges":[{"from":"loop","port":"body","to":"x"}]}`, nil)
	if err == nil {
		t.Fatal("expected max_iterations error")
	}
	app3 := New()
	c3, err := runWF(t, app3, `{"name":"r","nodes":[
	 {"name":"s","type":"data.set","config":{"k":0}},
	 {"name":"loop","type":"logic.repeat","config":{"count":4}},
	 {"name":"inc","type":"data.transform","config":{"k":"{{ $vars.k + 1 }}"}}],
	 "edges":[{"from":"s","to":"loop"},{"from":"loop","port":"body","to":"inc"}]}`, nil)
	if err != nil || c3.Var("k") != 4.0 {
		t.Fatalf("repeat k=%v err=%v", c3.Var("k"), err)
	}
}

// A join="all" node must not hang when one branch is not taken.
func TestJoinAllDeadPath(t *testing.T) {
	app := New()
	done := make(chan struct{})
	var c *ctx
	var err error
	go func() {
		c, err = runWF(t, app, `{"name":"j","nodes":[
		 {"name":"cond","type":"logic.if","config":{"condition":"{{ $vars.go == 1 }}"}},
		 {"name":"a","type":"data.set","config":{"a":1}},
		 {"name":"b","type":"data.set","config":{"b":1}},
		 {"name":"join","type":"data.set","join":"all","config":{"joined":true}}],
		 "edges":[{"from":"cond","port":"true","to":"a"},{"from":"cond","port":"false","to":"b"},
		  {"from":"a","to":"join"},{"from":"b","to":"join"}]}`, map[string]any{"go": 1.0})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("join all hung on dead path")
	}
	if err != nil || c.Var("joined") != true {
		t.Fatalf("err=%v joined=%v", err, c.Var("joined"))
	}
}

func TestFanOutFanInMerge(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"m","nodes":[
	 {"name":"src","type":"logic.fanOut"},
	 {"name":"a","type":"data.set","config":{"x":"A","to":"x"}},
	 {"name":"b","type":"data.set","config":{"y":"B","to":"y"}},
	 {"name":"m","type":"logic.merge","config":{"format":"object"}}],
	 "edges":[{"from":"src","to":"a"},{"from":"src","to":"b"},{"from":"a","to":"m"},{"from":"b","to":"m"}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Var("merged") == nil {
		t.Fatal("merge produced nothing")
	}
}

func TestJoinQuorumAndEach(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"q","nodes":[
	 {"name":"s1","type":"util.noop"},{"name":"s2","type":"util.noop"},{"name":"s3","type":"util.noop"},
	 {"name":"q","type":"data.set","join":"n","join_count":2,"config":{"q":true}}],
	 "edges":[{"from":"s1","to":"q"},{"from":"s2","to":"q"},{"from":"s3","to":"q"}]}`, nil)
	if err != nil || c.Var("q") != true {
		t.Fatalf("quorum err=%v", err)
	}
	app2 := New()
	n := 0
	app2.RegisterNode("count", func(c Ctx) error { n++; return nil })
	_, err = runWF(t, app2, `{"name":"e","nodes":[
	 {"name":"s1","type":"util.noop"},{"name":"s2","type":"util.noop"},
	 {"name":"c","type":"count","join":"each"}],
	 "edges":[{"from":"s1","to":"c"},{"from":"s2","to":"c"}]}`, nil)
	if err != nil || n != 2 {
		t.Fatalf("each n=%d err=%v", n, err)
	}
}

func TestSwitchCasesDefaultExclusiveEdges(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"s","nodes":[
	 {"name":"sw","type":"logic.switch","config":{"on":"{{ $vars.k }}","cases":[{"value":"a","port":"pa"},{"value":"b","port":"pb"}]}},
	 {"name":"na","type":"data.set","config":{"hit":"a"}},
	 {"name":"nb","type":"data.set","config":{"hit":"b"}},
	 {"name":"nd","type":"data.set","config":{"hit":"default"}}],
	 "edges":[{"from":"sw","port":"pa","to":"na"},{"from":"sw","port":"pb","to":"nb"},{"from":"sw","port":"default","to":"nd"}]}`,
		map[string]any{"k": "zzz"})
	if err != nil || c.Var("hit") != "default" {
		t.Fatalf("hit=%v err=%v", c.Var("hit"), err)
	}
	app2 := New()
	c2, err := runWF(t, app2, `{"name":"x","edge_mode":"","nodes":[
	 {"name":"g","type":"util.noop","edge_mode":"first"},
	 {"name":"hi","type":"data.set","config":{"tier":"hi"}},
	 {"name":"mid","type":"data.set","config":{"tier":"mid"}},
	 {"name":"lo","type":"data.set","config":{"tier":"lo"}}],
	 "edges":[{"from":"g","to":"hi","condition":"{{ $vars.v > 100 }}","priority":1},
	  {"from":"g","to":"mid","condition":"{{ $vars.v > 10 }}","priority":2},
	  {"from":"g","to":"lo","default":true}]}`, map[string]any{"v": 50.0})
	if err != nil || c2.Var("tier") != "mid" {
		t.Fatalf("tier=%v err=%v", c2.Var("tier"), err)
	}
}

func TestRetryErrorPortStopAndFail(t *testing.T) {
	app := New()
	tries := 0
	app.RegisterNode("flaky", func(c Ctx) error {
		tries++
		if tries < 3 {
			return fmt.Errorf("boom")
		}
		return nil
	})
	_, err := runWF(t, app, `{"name":"r","nodes":[{"name":"f","type":"flaky","retry":3,"retry_delay_ms":1}],"edges":[]}`, nil)
	if err != nil || tries != 3 {
		t.Fatalf("tries=%d err=%v", tries, err)
	}
	app2 := New()
	c, err := runWF(t, app2, `{"name":"e","nodes":[
	 {"name":"f","type":"logic.error","config":{"message":"bad"}},
	 {"name":"h","type":"data.set","config":{"handled":true}}],
	 "edges":[{"from":"f","port":"error","to":"h"}]}`, nil)
	if err != nil || c.Var("handled") != true {
		t.Fatalf("err=%v", err)
	}
	app3 := New()
	c3, err := runWF(t, app3, `{"name":"st","nodes":[
	 {"name":"a","type":"data.set","config":{"a":1}},
	 {"name":"stop","type":"logic.stop"},
	 {"name":"b","type":"data.set","config":{"b":1}}],
	 "edges":[{"from":"a","to":"stop"},{"from":"stop","to":"b"}]}`, nil)
	if err != nil || c3.Var("b") != nil || c3.Var("a") == nil {
		t.Fatalf("stop err=%v b=%v", err, c3.Var("b"))
	}
}

func TestWaitEventSignalAndTimeout(t *testing.T) {
	app := New()
	go func() {
		time.Sleep(50 * time.Millisecond)
		app.SignalWorkflow("order-1", map[string]any{"approved": true})
	}()
	c, err := runWF(t, app, `{"name":"w","nodes":[
	 {"name":"wait","type":"logic.waitEvent","config":{"key":"order-1","timeout_ms":2000,"to":"ev"}},
	 {"name":"ok","type":"data.set","config":{"resumed":true}}],
	 "edges":[{"from":"wait","to":"ok"}]}`, nil)
	if err != nil || c.Var("resumed") != true {
		t.Fatalf("err=%v", err)
	}
	app2 := New()
	c2, err := runWF(t, app2, `{"name":"w","nodes":[
	 {"name":"wait","type":"logic.waitEvent","config":{"key":"never","timeout_ms":30}},
	 {"name":"t","type":"data.set","config":{"timedOut":true}}],
	 "edges":[{"from":"wait","port":"timeout","to":"t"}]}`, nil)
	if err != nil || c2.Var("timedOut") != true {
		t.Fatalf("err=%v", err)
	}
}

func TestDedupeAndDataNodes(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"d","nodes":[
	 {"name":"r","type":"data.range","config":{"start":0,"end":6,"to":"items"}},
	 {"name":"lim","type":"data.limit","config":{"from":"items","count":3,"offset":1,"to":"lim"}},
	 {"name":"rev","type":"data.reverse","config":{"from":"lim","to":"rev"}}],
	 "edges":[{"from":"r","to":"lim"},{"from":"lim","to":"rev"}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := c.Var("rev").([]any)
	if len(rev) != 3 || rev[0] != 3.0 || rev[2] != 1.0 {
		t.Fatalf("rev=%v", rev)
	}
	app2 := New()
	for i, want := range []any{nil, "dup"} {
		c, err := runWF(t, app2, fmt.Sprintf(`{"name":"dd%d","nodes":[
		 {"name":"dd","type":"logic.dedupe","config":{"key":"k1"}},
		 {"name":"d","type":"data.set","config":{"state":"dup"}}],
		 "edges":[{"from":"dd","port":"duplicate","to":"d"}]}`, i), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Var("state"); got != want {
			t.Fatalf("run %d: state=%v want %v", i, got, want)
		}
	}
}

func TestLoopValidation(t *testing.T) {
	app := New()
	if _, err := app.LoadWorkflowJSON([]byte(`{"name":"bad","nodes":[{"name":"l","type":"logic.iterator"}],"edges":[]}`)); err == nil {
		t.Fatal("iterator without body should fail")
	}
	if _, err := app.LoadWorkflowJSON([]byte(`{"name":"cyc","nodes":[{"name":"a","type":"util.noop"},{"name":"b","type":"util.noop"}],
	 "edges":[{"from":"a","to":"b"},{"from":"b","to":"a"}]}`)); err == nil {
		t.Fatal("cycle should fail")
	}
}

func TestNestedIterator(t *testing.T) {
	app := New()
	c, err := runWF(t, app, `{"name":"n","nodes":[
	 {"name":"outer","type":"logic.iterator","config":{"from":"rows","to":"sums"}},
	 {"name":"inner","type":"logic.iterator","config":{"from":"item","to":"result"}},
	 {"name":"sq","type":"data.transform","config":{"result":"{{ $item * $item }}"}}],
	 "edges":[{"from":"outer","port":"item","to":"inner"},{"from":"inner","port":"item","to":"sq"}]}`,
		map[string]any{"rows": []any{[]any{1.0, 2.0}, []any{3.0}}})
	if err != nil {
		t.Fatal(err)
	}
	sums, _ := c.Var("sums").([]any)
	if len(sums) != 2 {
		t.Fatalf("sums=%v", sums)
	}
	if first, _ := sums[0].([]any); len(first) != 2 || first[1] != 4.0 {
		t.Fatalf("sums=%v", sums)
	}
}
