package vayu

import (
	"path/filepath"
	"testing"
)

func TestSubWorkflowForEachBatchKV(t *testing.T) {
	app := New()
	kvPath := filepath.Join(t.TempDir(), "kv.json")
	if _, err := app.OpenKV(kvPath); err != nil {
		t.Fatal(err)
	}
	// Sub-workflow: result = item * 2 via transform.
	if _, err := app.LoadWorkflowJSON([]byte(`{
		"name":"double",
		"nodes":[{"name":"t","type":"data.transform","config":{"result":"{{ $item * 2 }}"}}],
		"edges":[]
	}`)); err != nil {
		t.Fatal(err)
	}
	def := &WorkflowDef{
		Name: "main-flow",
		Nodes: []NodeDef{
			{Name: "each", Type: "logic.forEach", Config: map[string]any{
				"from": "nums", "workflow": "double", "to": "doubled"}},
			{Name: "batch", Type: "data.batch", Config: map[string]any{
				"from": "doubled", "size": float64(2), "to": "batches"}},
			{Name: "save", Type: "kv.set", Config: map[string]any{
				"key": "doubled", "from": "doubled"}},
			{Name: "load", Type: "kv.get", Config: map[string]any{
				"key": "doubled", "to": "loaded"}},
		},
		Edges: []EdgeDef{
			{From: "each", To: "batch"}, {From: "batch", To: "save"},
			{From: "save", To: "load"},
		},
	}
	c := newCtx(app)
	c.Var("nums", []any{float64(1), float64(2), float64(3)})
	if err := app.executeWorkflowDef(c, def); err != nil {
		t.Fatal(err)
	}
	doubled, _ := c.Var("doubled").([]any)
	if len(doubled) != 3 || doubled[0] != float64(2) || doubled[2] != float64(6) {
		t.Fatalf("forEach doubled: %v", doubled)
	}
	batches, _ := c.Var("batches").([]any)
	if len(batches) != 2 {
		t.Fatalf("batches: %v", batches)
	}
	loaded, _ := c.Var("loaded").([]any)
	if len(loaded) != 3 {
		t.Fatalf("kv loaded: %v", loaded)
	}
	// Persistence across reopen.
	app2 := New()
	kv2, err := app2.OpenKV(kvPath)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := kv2.Get("doubled").([]any); len(v) != 3 {
		t.Fatalf("kv persisted: %v", kv2.Get("doubled"))
	}
}

func TestErrorWorkflow(t *testing.T) {
	app := New()
	if _, err := app.LoadWorkflowJSON([]byte(`{
		"name":"on-error",
		"nodes":[{"name":"log","type":"util.log","config":{"message":"failed"}}],
		"edges":[]
	}`)); err != nil {
		t.Fatal(err)
	}
	app.OnWorkflowError("on-error")
	app.RegisterNode("test.fail", func(c Ctx) error {
		return Err(500, "kaboom")
	})
	def := &WorkflowDef{
		Name:  "failing",
		Nodes: []NodeDef{{Name: "f", Type: "test.fail"}},
	}
	if err := app.executeWorkflowDef(newCtx(app), def); err == nil {
		t.Fatal("expected failure")
	}
	found := false
	for _, e := range app.Executions() {
		if e.Workflow == "on-error" && e.Status == "succeeded" {
			found = true
		}
	}
	if !found {
		t.Fatalf("error workflow did not run: %+v", app.Executions())
	}
}
