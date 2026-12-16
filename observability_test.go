package vayu

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMetricsAndTracing(t *testing.T) {
	app := New()
	app.Use(app.MetricsMiddleware(), app.TracingMiddleware())
	var spans []Span
	app.SetTracer(func(s Span) { spans = append(spans, s) })
	app.Get("/hello/:name", func(c Ctx) error { return c.SendString("hi") })
	app.MountMetrics("/metrics")
	base := startTestApp(t, app)
	doReq(t, "GET", base+"/hello/sujit", "", nil)
	code, body, _ := doReq(t, "GET", base+"/metrics", "", nil)
	if code != 200 || !strings.Contains(body, "vayu_requests_total") ||
		!strings.Contains(body, `route="GET /hello/:name"`) {
		t.Fatalf("metrics: %d %s", code, body)
	}
	if len(spans) == 0 || spans[0].TraceID == "" {
		t.Fatalf("spans: %+v", spans)
	}
}

func TestHTTPNodePaginationAndAuth(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret-key" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "2" {
			fmt.Fprint(w, `{"items":[3,4],"next":""}`)
		} else {
			fmt.Fprintf(w, `{"items":[1,2],"next":%q}`, srv.URL+"/items?page=2")
		}
	}))
	defer srv.Close()
	app := New()
	def := &WorkflowDef{
		Name: "fetch-all",
		Nodes: []NodeDef{{Name: "fetch", Type: "http.request", Config: map[string]any{
			"url":        srv.URL + "/items",
			"auth":       map[string]any{"type": "apiKey", "header": "X-API-Key", "value": "secret-key"},
			"pagination": map[string]any{"nextField": "next", "itemsField": "items", "maxPages": float64(5)},
			"to":         "all",
		}}},
	}
	c := newCtx(app)
	if err := app.executeWorkflowDef(c, def); err != nil {
		t.Fatal(err)
	}
	if items, _ := c.Var("all").([]any); len(items) != 4 {
		t.Fatalf("paginated items: %v", c.Var("all"))
	}
}

func TestAdminExtPinnedReplayCredentials(t *testing.T) {
	app := New()
	credPath := filepath.Join(t.TempDir(), "creds.json")
	if err := app.OpenCredentialStore(credPath, "test-passphrase"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.LoadWorkflowJSON([]byte(`{
		"name":"echo-flow",
		"nodes":[{"name":"t","type":"data.transform","config":{"seen":"{{ $json.v }}"}}],
		"edges":[]
	}`)); err != nil {
		t.Fatal(err)
	}
	app.MountAdmin("/admin")
	base := startTestApp(t, app)
	// Credentials CRUD.
	code, _, _ := doReq(t, "POST", base+"/admin/credentials",
		`{"name":"api-key","value":"xyz"}`, map[string]string{"Content-Type": "application/json"})
	if code != 201 {
		t.Fatalf("cred create: %d", code)
	}
	code, body, _ := doReq(t, "GET", base+"/admin/credentials", "", nil)
	if code != 200 || !strings.Contains(body, "api-key") || strings.Contains(body, "xyz") {
		t.Fatalf("cred list leaks or missing: %d %s", code, body)
	}
	// Pinned data.
	code, _, _ = doReq(t, "POST", base+"/admin/workflows/echo-flow/pinned",
		`{"v":42}`, map[string]string{"Content-Type": "application/json"})
	if code != 200 {
		t.Fatalf("pin: %d", code)
	}
	code, body, _ = doReq(t, "GET", base+"/admin/workflows/echo-flow/pinned", "", nil)
	if !strings.Contains(body, "42") {
		t.Fatalf("pinned get: %s", body)
	}
	// Run then replay.
	code, body, _ = doReq(t, "POST", base+"/admin/workflows/echo-flow/run",
		`{"v":7}`, map[string]string{"Content-Type": "application/json"})
	if code != 200 {
		t.Fatalf("run: %d %s", code, body)
	}
	execs := app.Executions()
	last := execs[len(execs)-1]
	code, body, _ = doReq(t, "POST",
		fmt.Sprintf("%s/admin/executions/%d/replay", base, last.ID), "", nil)
	if code != 200 || !strings.Contains(body, "succeeded") {
		t.Fatalf("replay: %d %s", code, body)
	}
	// Node catalog.
	code, body, _ = doReq(t, "GET", base+"/admin/node-types", "", nil)
	if code != 200 || !strings.Contains(body, "http.request") {
		t.Fatalf("catalog: %d", code)
	}
}

func TestFileConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(
		`{"addr":":9090","cells":2,"metricsPath":"/metrics","kvPath":"`+
			filepath.Join(dir, "kv.json")+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAYU_ADDR", ":7070")
	fc, err := LoadFileConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if fc.Addr != ":7070" || fc.Cells != 2 {
		t.Fatalf("config: %+v", fc)
	}
	app := New(fc.AppConfig())
	if err := fc.Apply(app); err != nil {
		t.Fatal(err)
	}
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	base := startTestApp(t, app)
	code, body, _ := doReq(t, "GET", base+"/metrics", "", nil)
	if code != 200 || !strings.Contains(body, "vayu_requests_total") {
		t.Fatalf("config metrics: %d %s", code, body)
	}
}

func TestChaChaQUICKeys(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	keys, err := deriveKeys(secret, 0x1303)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0xc0, 0, 0, 0, 1}
	payload := []byte("hello quic chacha")
	ct, err := keys.SealQUICPacket(42, header, payload)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := keys.OpenQUICPacket(42, header, ct)
	if err != nil || string(pt) != string(payload) {
		t.Fatalf("chacha packet roundtrip: %v %q", err, pt)
	}
	mask, err := keys.QUICHeaderProtectionMask(make([]byte, 16))
	if err != nil || len(mask) != 5 {
		t.Fatalf("chacha hp mask: %v %d", err, len(mask))
	}
	// AES-256 suite derivation (SHA-384 HKDF).
	secret48 := make([]byte, 48)
	keys256, err := deriveKeys(secret48, 0x1302)
	if err != nil {
		t.Fatal(err)
	}
	ct2, _ := keys256.SealQUICPacket(1, header, payload)
	pt2, err := keys256.OpenQUICPacket(1, header, ct2)
	if err != nil || string(pt2) != string(payload) {
		t.Fatalf("aes256 roundtrip: %v", err)
	}
}
