package vayu

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/oarkflow/vayu/json"
)

func adminTestServer(t *testing.T) (*App, string, *Client) {
	t.Helper()
	app := New()
	app.MountAdmin("/admin")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })
	return app, "http://" + ln.Addr().String(), NewClient(ClientAllowPrivate(true))
}

func TestEditorPageAndNodeCatalog(t *testing.T) {
	_, base, cl := adminTestServer(t)
	st, body, err := cl.Get(base + "/admin/ui")
	if err != nil || st != 200 || !strings.Contains(string(body), "Vayu Workflow Editor") ||
		strings.Contains(string(body), "prompt(") || !strings.Contains(string(body), "data-handle") {
		t.Fatalf("editor page: %d %v", st, err)
	}
	st, body, _ = cl.Get(base + "/admin/node-types")
	if st != 200 {
		t.Fatalf("node-types: %d", st)
	}
	var types []NodeTypeInfo
	if err := json.Unmarshal(body, &types); err != nil {
		t.Fatal(err)
	}
	by := map[string]NodeTypeInfo{}
	for _, nt := range types {
		by[nt.Type] = nt
	}
	for _, want := range []string{"logic.iterator", "logic.while", "logic.repeat", "logic.merge", "logic.waitEvent",
		"logic.dedupe", "logic.stop", "logic.error", "workflow.call", "data.range", "data.groupBy", "logic.switch"} {
		nt, ok := by[want]
		if !ok || nt.Category == "" {
			t.Errorf("catalog missing or uncategorised: %s", want)
		}
	}
	if p := by["logic.iterator"].Ports; len(p) < 2 || p[0] != "item" {
		t.Errorf("iterator ports: %v", p)
	}
}

func TestAdminSaveValidateDeleteNoDuplicateRoutes(t *testing.T) {
	app, base, cl := adminTestServer(t)
	def := `{"name":"ed","triggers":[{"type":"http.route","method":"POST","path":"/ed"}],
	 "nodes":[{"name":"s","type":"data.set","config":{"v":1}},{"name":"r","type":"http.respond"}],
	 "edges":[{"from":"s","to":"r"}]}`
	if st, b, _ := cl.Post(base+"/admin/workflows/validate", []byte(def)); st != 200 {
		t.Fatalf("validate good: %d %s", st, b)
	}
	bad := `{"name":"bad","nodes":[{"name":"l","type":"logic.iterator"}],"edges":[]}`
	if st, b, _ := cl.Post(base+"/admin/workflows/validate", []byte(bad)); st != 400 || !strings.Contains(string(b), "item") {
		t.Fatalf("validate bad: %d %s", st, b)
	}
	if st, _, _ := cl.Post(base+"/admin/workflows", []byte(def)); st != 201 {
		t.Fatalf("save: %d", st)
	}
	// Re-save (editor edit) with a changed config; the single route must run the new version.
	def2 := strings.Replace(def, `"v":1`, `"v":2`, 1)
	for i := 0; i < 3; i++ {
		if st, b, _ := cl.Post(base+"/admin/workflows", []byte(def2)); st != 201 {
			t.Fatalf("re-save: %d %s", st, b)
		}
	}
	st, b, _ := cl.Post(base+"/ed", []byte(`{}`))
	if st != 200 || !strings.Contains(string(b), `"v":2`) {
		t.Fatalf("live route should run saved v2: %d %s", st, b)
	}
	if n := len(app.Workflows()); n != 1 {
		t.Fatalf("workflows=%d", n)
	}
	// Removing the trigger makes the route inert.
	noTrig := `{"name":"ed","triggers":[],"nodes":[{"name":"r","type":"http.respond"}],"edges":[]}`
	_, _, _ = cl.Post(base+"/admin/workflows", []byte(noTrig))
	if st, _, _ := cl.Post(base+"/ed", []byte(`{}`)); st != 404 {
		t.Fatalf("removed trigger should 404, got %d", st)
	}
	if st, _, _ := cl.Do("DELETE", base+"/admin/workflows/ed", nil); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if len(app.Workflows()) != 0 {
		t.Fatal("workflow not deleted")
	}
}
