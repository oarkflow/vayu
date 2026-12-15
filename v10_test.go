package vayu

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtendedNodes(t *testing.T) {
	app := New()
	def := &WorkflowDef{
		Name: "ext-nodes",
		Nodes: []NodeDef{
			{Name: "split", Type: "data.split", Config: map[string]any{
				"from": "csv", "separator": ",", "to": "parts"}},
			{Name: "nums", Type: "data.map", Config: map[string]any{
				"from": "parts", "template": "{{ $item }}", "to": "raw"}},
			{Name: "agg", Type: "data.aggregate", Config: map[string]any{
				"from": "amounts", "op": "sum", "to": "total"}},
			{Name: "filt", Type: "data.filter", Config: map[string]any{
				"from": "amounts", "condition": "{{ $item > 15 }}", "to": "big"}},
			{Name: "enc", Type: "encoding.base64", Config: map[string]any{
				"from": "secret", "to": "encoded"}},
			{Name: "dec", Type: "encoding.base64Decode", Config: map[string]any{
				"from": "encoded", "to": "decoded"}},
			{Name: "uuid", Type: "crypto.uuid", Config: map[string]any{"to": "id"}},
			{Name: "csv", Type: "data.csvParse", Config: map[string]any{
				"from": "csvdata", "to": "rows"}},
			{Name: "cacheSet", Type: "cache.set", Config: map[string]any{
				"key": "greeting", "from": "secret"}},
			{Name: "cacheGet", Type: "cache.get", Config: map[string]any{
				"key": "greeting", "to": "fromCache"}},
		},
		Edges: []EdgeDef{
			{From: "split", To: "nums"}, {From: "nums", To: "agg"},
			{From: "agg", To: "filt"}, {From: "filt", To: "enc"},
			{From: "enc", To: "dec"}, {From: "dec", To: "uuid"},
			{From: "uuid", To: "csv"}, {From: "csv", To: "cacheSet"},
			{From: "cacheSet", To: "cacheGet"},
		},
	}
	c := newCtx(app)
	c.Var("csv", "a,b,c")
	c.Var("amounts", []any{float64(10), float64(20), float64(30)})
	c.Var("secret", "hello vayu")
	c.Var("csvdata", "name,age\nSujit,30\nAsha,25\n")
	if err := app.executeWorkflowDef(c, def); err != nil {
		t.Fatal(err)
	}
	if c.Var("total") != float64(60) {
		t.Fatalf("aggregate: %v", c.Var("total"))
	}
	if big, _ := c.Var("big").([]any); len(big) != 2 {
		t.Fatalf("filter: %v", c.Var("big"))
	}
	if c.Var("decoded") != "hello vayu" {
		t.Fatalf("base64 roundtrip: %v", c.Var("decoded"))
	}
	if id, _ := c.Var("id").(string); len(id) != 36 {
		t.Fatalf("uuid: %v", c.Var("id"))
	}
	if rows, _ := c.Var("rows").([]any); len(rows) != 2 {
		t.Fatalf("csv rows: %v", c.Var("rows"))
	}
	if c.Var("fromCache") != "hello vayu" {
		t.Fatalf("cache: %v", c.Var("fromCache"))
	}
}

func TestWebhookAndFileTriggers(t *testing.T) {
	app := New()
	if _, err := app.LoadWorkflowJSON([]byte(`{
		"name":"hook",
		"nodes":[
			{"name":"set","type":"data.set","config":{"seen":true}},
			{"name":"resp","type":"http.respond","config":{"status":202}}
		],
		"edges":[{"from":"set","to":"resp"}]
	}`)); err != nil {
		t.Fatal(err)
	}
	app.WebhookTrigger("/hooks/test", "hook")
	base := startTestApp(t, app)
	status, _, _ := doReq(t, "POST", base+"/hooks/test", `{"x":1}`, nil)
	if status != 202 {
		t.Fatalf("webhook status: %d", status)
	}

	// File watch trigger.
	dir := t.TempDir()
	path := filepath.Join(dir, "watched.txt")
	if err := os.WriteFile(path, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	app.FileWatchTrigger(path, 50*time.Millisecond, func(c Ctx) error {
		if data, ok := c.Var("data").(map[string]any); ok {
			got <- data["content"].(string)
		}
		return nil
	})
	time.Sleep(150 * time.Millisecond)
	if err := os.WriteFile(path, []byte("v2-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case content := <-got:
		if !strings.Contains(content, "v2") {
			t.Fatalf("file trigger content: %q", content)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("file watch trigger did not fire")
	}
}
