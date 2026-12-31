package vayu

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runDef(t *testing.T, app *App, def WorkflowDef) error {
	t.Helper()
	if _, err := app.LoadWorkflow(def); err != nil {
		return err
	}
	return app.RunWorkflow(def.Name, newCtx(app))
}

func TestWorkflowGrantFSAndCredentialDenied(t *testing.T) {
	dir := t.TempDir()
	inside := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(inside, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := New(Config{DisableSignals: true})
	app.SetWorkflowSecurity(WorkflowSecurityConfig{
		Grants: map[string]NodeGrant{
			"read":  {FSRoots: []string{dir}},
			"fetch": {EgressHosts: []string{"api.example.com"}, Credentials: []string{"allowed-key"}},
		},
	})
	// Inside root: allowed.
	if err := runDef(t, app, WorkflowDef{Name: "wf-in", Nodes: []NodeDef{
		{Name: "read", Type: "file.read", Config: map[string]any{"path": inside, "to": "data"}},
	}}); err != nil {
		t.Fatalf("inside root denied: %v", err)
	}
	// Outside root (incl. traversal): denied.
	for _, p := range []string{"/etc/passwd", filepath.Join(dir, "..", "escape.txt")} {
		err := runDef(t, app, WorkflowDef{Name: "wf-out", Nodes: []NodeDef{
			{Name: "read", Type: "file.read", Config: map[string]any{"path": p, "to": "data"}},
		}})
		if err == nil || !strings.Contains(err.Error(), "denied") {
			t.Fatalf("path %s: err=%v, want grant denial", p, err)
		}
	}
	// Credential outside grant: denied before any fetch.
	err := runDef(t, app, WorkflowDef{Name: "wf-cred", Nodes: []NodeDef{
		{Name: "fetch", Type: "api.httpCall", Credential: "prod-admin-key",
			Config: map[string]any{"url": "https://api.example.com/x"}},
	}})
	if err == nil || !strings.Contains(err.Error(), "credential") {
		t.Fatalf("credential grant: err=%v", err)
	}
	// Egress host outside grant: denied.
	err = runDef(t, app, WorkflowDef{Name: "wf-egress", Nodes: []NodeDef{
		{Name: "fetch", Type: "api.httpCall",
			Config: map[string]any{"url": "https://169.254.169.254/latest/"}},
	}})
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("egress grant: err=%v", err)
	}
	// SQL profile outside grant: denied.
	err = runDef(t, app, WorkflowDef{Name: "wf-sql", Nodes: []NodeDef{
		{Name: "q", Type: "sql.query", Config: map[string]any{"db": "prod", "query": "SELECT 1"}},
	}})
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("sql grant: err=%v", err)
	}
}

func TestWorkflowSignedRequiredAndAuthRequireFailsClosed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	app := New(Config{DisableSignals: true})
	app.SetWorkflowSecurity(WorkflowSecurityConfig{RequireSigned: true, TrustedKeys: []ed25519.PublicKey{pub}})
	def := WorkflowDef{Name: "wf-signed", Nodes: []NodeDef{{Name: "n", Type: "util.noop"}}}
	if _, err := app.LoadWorkflow(def); err == nil {
		t.Fatal("unsigned workflow accepted under RequireSigned")
	}
	signed, err := SignWorkflow(def, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.LoadWorkflow(signed); err != nil {
		t.Fatalf("signed workflow refused: %v", err)
	}
	tampered := signed
	tampered.Nodes = []NodeDef{{Name: "n", Type: "file.read", Config: map[string]any{"path": "/etc/passwd"}}}
	if _, err := app.LoadWorkflow(tampered); err == nil {
		t.Fatal("tampered workflow accepted")
	}
	// auth.require with empty token/role fails closed.
	app2 := New(Config{DisableSignals: true})
	err = runDef(t, app2, WorkflowDef{Name: "wf-auth", Nodes: []NodeDef{
		{Name: "a", Type: "auth.require", Config: map[string]any{}},
	}})
	if err == nil {
		t.Fatal("auth.require with no token/role passed")
	}
}

func TestJournalNoSecretPlaintextAndEncrypted(t *testing.T) {
	const secret = "sk-live-verysecretvalue"
	for _, tc := range []struct {
		name string
		opts JournalOptions
	}{
		{"redacted", JournalOptions{}},
		{"encrypted", JournalOptions{Key: []byte("0123456789abcdef0123456789abcdef")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			app := New(Config{DisableSignals: true})
			if err := app.EnableJournalWithOptions(dir, tc.opts); err != nil {
				t.Fatal(err)
			}
			app.journalWrite(journalEvent{Type: "step", ID: 1, Workflow: "wf", Status: "succeeded",
				Error: "node1", Vars: map[string]any{"api_token": secret, "nested": map[string]any{"password": secret}}})
			raw, err := os.ReadFile(filepath.Join(dir, "executions.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), secret) {
				t.Fatal("journal contains secret plaintext")
			}
			info, _ := os.Stat(filepath.Join(dir, "executions.jsonl"))
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("journal mode %v, want 0600", info.Mode().Perm())
			}
			events, err := app.JournalEvents()
			if err != nil || len(events) != 1 {
				t.Fatalf("read back: %v %d", err, len(events))
			}
			if tc.name == "encrypted" && events[0].Vars["api_token"] != secret {
				t.Fatal("encrypted journal lost vars needed for resume")
			}
			if tc.name == "redacted" && events[0].Vars["api_token"] != "***" {
				t.Fatalf("redacted journal var = %v", events[0].Vars["api_token"])
			}
			// Tamper: flip a byte in the record; chain must catch it.
			// Flip one hex char of the record hash.
			rawStr := string(raw)
			i := strings.Index(rawStr, `"hash":"`) + len(`"hash":"`)
			repl := "0"
			if rawStr[i] == '0' {
				repl = "1"
			}
			tampered := rawStr[:i] + repl + rawStr[i+1:]
			_ = os.WriteFile(filepath.Join(dir, "executions.jsonl"), []byte(tampered), 0o600)
			if _, err := app.JournalEvents(); err == nil {
				t.Fatal("tampered journal accepted")
			}
		})
	}
}

func TestMCPAllowlistAndIdentity(t *testing.T) {
	app := New(Config{DisableSignals: true})
	app.Get("/items", func(c Ctx) error {
		return c.JSONMap(Map{"principal": c.Principal().ID, "auth": c.Get("Authorization")})
	})
	app.Get("/admin-thing", func(c Ctx) error { return c.SendString("secret") })
	// Auth middleware stand-in: principal from header.
	app.Use(func(next Handler) Handler {
		return func(c Ctx) error {
			if c.Get("X-User") != "" {
				c.SetPrincipal(Principal{ID: c.Get("X-User"), Authenticated: true})
			}
			return next(c)
		}
	})
	app.MountMCPWithConfig("/mcp", MCPConfig{AllowedTools: []string{"get_items"}, RequireAuth: true})

	call := func(tool, user string) string {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
		req, _ := http.NewRequest("POST", "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.Header.Set("X-User", user)
			req.Header.Set("Authorization", "Bearer tok")
		}
		return app.Test(req).String()
	}
	if out := call("get_admin-thing", "alice"); !strings.Contains(out, "not in allowlist") || strings.Contains(out, "secret") {
		t.Fatalf("non-allowlisted tool not denied: %s", out)
	}
	if out := call("get_items", ""); !strings.Contains(out, "authentication required") {
		t.Fatalf("anonymous MCP call not denied: %s", out)
	}
	out := call("get_items", "alice")
	if !strings.Contains(out, "alice") || !strings.Contains(out, "Bearer tok") {
		t.Fatalf("caller identity not propagated: %s", out)
	}
}

func TestAdminGuardRoleCSRF(t *testing.T) {
	app := New(Config{DisableSignals: true})
	var audited int
	sink := sinkFunc(func(ev SecurityEvent) error { audited++; return nil })
	app.Use(func(next Handler) Handler {
		return func(c Ctx) error {
			if c.Get("X-User") == "root" {
				c.SetPrincipal(Principal{ID: "root", Authenticated: true, Roles: []string{"admin"}})
			} else if c.Get("X-User") != "" {
				c.SetPrincipal(Principal{ID: c.Get("X-User"), Authenticated: true})
			}
			return next(c)
		}
	})
	auth := func(next Handler) Handler { return func(c Ctx) error { return next(c) } }
	app.MountAdminWithGuard("/admin", auth, AdminGuardConfig{Role: "admin", Audit: sink})

	get := func(user string) int {
		req, _ := http.NewRequest("GET", "/admin/healthz", nil)
		req.Header.Set("X-User", user)
		return app.Test(req).Status
	}
	if get("") != 401 || get("bob") != 403 || get("root") != 200 {
		t.Fatalf("admin guard statuses: anon=%d bob=%d root=%d", get(""), get("bob"), get("root"))
	}
	// Mutation without CSRF token refused; with double-submit passes guard.
	req, _ := http.NewRequest("POST", "/admin/workflows/validate", strings.NewReader(`{"name":"x","nodes":[]}`))
	req.Header.Set("X-User", "root")
	if app.Test(req).Status != 403 {
		t.Fatal("admin mutation without CSRF accepted")
	}
	req, _ = http.NewRequest("POST", "/admin/workflows/validate", strings.NewReader(`{"name":"x","nodes":[]}`))
	req.Header.Set("X-User", "root")
	req.Header.Set("X-CSRF-Token", "tok123")
	req.Header.Set("Cookie", "vayu_csrf=tok123")
	if st := app.Test(req).Status; st == 403 {
		t.Fatalf("admin mutation with CSRF refused: %d", st)
	}
	if audited == 0 {
		t.Fatal("admin actions not audited")
	}
}

type sinkFunc func(SecurityEvent) error

func (f sinkFunc) AppendSecurityEvent(ev SecurityEvent) error { return f(ev) }
