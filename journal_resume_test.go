package vayu

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

func TestResumeRestoresVarsAndOutputs(t *testing.T) {
	app := New()
	if err := app.EnableJournal(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	fail := atomic.Bool{}
	fail.Store(true)
	var setRuns atomic.Int32
	app.RegisterNode("test.set", func(c Ctx) error {
		setRuns.Add(1)
		c.Var("order_id", "ORD-42")
		c.Output("total", float64(99))
		return nil
	})
	app.RegisterNode("test.maybeFail", func(c Ctx) error {
		if fail.Load() {
			return errors.New("boom")
		}
		// Resumed run must see restored vars/outputs.
		if c.Var("order_id") != "ORD-42" {
			return errors.New("vars not restored: " + sprintAny(c.Var("order_id")))
		}
		if c.Output("total") != float64(99) {
			return errors.New("outputs not restored")
		}
		return nil
	})
	def := &WorkflowDef{
		Name: "resume-test",
		Nodes: []NodeDef{
			{Name: "set", Type: "test.set"},
			{Name: "maybe", Type: "test.maybeFail"},
		},
		Edges: []EdgeDef{{From: "set", To: "maybe"}},
	}
	c := newCtx(app)
	if err := app.executeWorkflowDef(c, def); err == nil {
		t.Fatal("first run must fail")
	}
	execs := app.Executions()
	execID := execs[len(execs)-1].ID
	fail.Store(false)
	c2 := newCtx(app)
	if err := app.ResumeWorkflow(c2, def, execID); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if setRuns.Load() != 1 {
		t.Fatalf("completed node re-ran %d times", setRuns.Load())
	}
}

func sprintAny(v any) string {
	if v == nil {
		return "<nil>"
	}
	return v.(string)
}

func TestWorkflowJoinAll(t *testing.T) {
	app := New()
	var order []string
	mk := func(name string) Handler {
		return func(c Ctx) error {
			order = append(order, name)
			return nil
		}
	}
	app.RegisterNode("test.a", mk("a"))
	app.RegisterNode("test.b", mk("b"))
	app.RegisterNode("test.join", mk("join"))
	def := &WorkflowDef{
		Name: "join-test",
		Nodes: []NodeDef{
			{Name: "a", Type: "test.a"},
			{Name: "b", Type: "test.b"},
			{Name: "join", Type: "test.join", Join: "all"},
		},
		Edges: []EdgeDef{{From: "a", To: "join"}, {From: "b", To: "join"}},
	}
	if err := app.executeWorkflowDef(newCtx(app), def); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(order, ",")
	if !strings.HasSuffix(joined, "join") || strings.Count(joined, "join") != 1 {
		t.Fatalf("join order: %s", joined)
	}
	if len(order) != 3 {
		t.Fatalf("expected a,b,join got %v", order)
	}
}

func TestAdminWorkflowRun(t *testing.T) {
	app := New()
	app.MountAdmin("/admin")
	if _, err := app.LoadWorkflowJSON([]byte(`{
		"name":"greet",
		"nodes":[{"name":"set","type":"data.set","config":{"key":"msg","value":"hello"}}],
		"edges":[]
	}`)); err != nil {
		t.Fatal(err)
	}
	base := startTestApp(t, app)
	status, body, _ := doReq(t, "POST", base+"/admin/workflows/greet/run", `{}`, nil)
	if status != 200 || !strings.Contains(body, "succeeded") {
		t.Fatalf("admin run: %d %s", status, body)
	}
	// Editor has config + test-run controls.
	_, editor, _ := doReq(t, "GET", base+"/admin/ui", "", nil)
	for _, want := range []string{"Edit node config", "Test run", "testRun", "editConfig"} {
		if !strings.Contains(editor, want) {
			t.Fatalf("editor missing %q", want)
		}
	}
}

func TestTemplateCompiler(t *testing.T) {
	out, err := CompileTemplateToGo("RenderPage",
		`<h1>{{.Title}}</h1>{{if .Admin}}<p>admin</p>{{else}}<p>guest</p>{{end}}{{.Body | raw}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"func RenderPage(data vayu.Map) string",
		`html.EscapeString(fmt.Sprint(data["Title"]))`,
		`vayu.Truthy(data["Admin"])`,
		`sb.WriteString(fmt.Sprint(data["Body"]))`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("compiled template missing %q:\n%s", want, out)
		}
	}
	if _, err := CompileTemplateToGo("X", `{{range .Items}}{{end}}`); err == nil {
		t.Fatal("unsupported action must error")
	}
	if _, err := CompileTemplateToGo("X", `{{if .A}}oops`); err == nil {
		t.Fatal("unclosed if must error")
	}
}
