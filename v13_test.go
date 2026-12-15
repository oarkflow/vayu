package vayu

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testPlugin struct{}

func (testPlugin) Name() string { return "test-plugin" }
func (testPlugin) Install(app *App) error {
	app.Get("/from-plugin", func(c Ctx) error { return c.SendString("plugin") })
	app.RegisterNode("test.node", func(c Ctx) error { c.Var("x", 1); return nil })
	return nil
}

func TestPluginAndHooks(t *testing.T) {
	app := New(Config{Cells: -1, DisableStartupMessage: true})
	var events []string
	app.AddHook(Hooks{
		OnStartup:  []func(*App){func(*App) { events = append(events, "startup") }},
		OnRequest:  []func(Ctx){func(c Ctx) { events = append(events, "req "+c.Path()) }},
		OnResponse: []func(Ctx, int, time.Duration){func(c Ctx, s int, d time.Duration) { events = append(events, "resp") }},
	})
	app.UsePlugin(testPlugin{})
	if got := app.Plugins(); len(got) != 1 || got[0] != "test-plugin" {
		t.Fatalf("plugins %v", got)
	}
	if _, ok := app.Plugin("test-plugin"); !ok {
		t.Fatal("plugin lookup")
	}
	base := startTestApp(t, app)
	resp, err := http.Get(base + "/from-plugin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plugin" {
		t.Fatalf("body %s", body)
	}
	joined := strings.Join(events, ",")
	if !strings.Contains(joined, "req /from-plugin") || !strings.Contains(joined, "resp") {
		t.Fatalf("hooks %v", events)
	}
	banner := app.Banner("127.0.0.1:8080")
	if !strings.Contains(banner, "Listening on") || !strings.Contains(banner, "test-plugin") {
		t.Fatalf("banner:\n%s", banner)
	}
}

func TestLayoutRendering(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "layout.html"),
		[]byte(`<html><head><title>{{.Title}}</title></head><body>{{.Embed}}</body></html>`), 0644)
	os.WriteFile(filepath.Join(dir, "home.html"), []byte(`<h1>Hello {{.Name}}</h1>`), 0644)
	app := New(Config{Cells: -1})
	if err := app.Views(dir, "layout"); err != nil {
		t.Fatal(err)
	}
	app.Get("/", func(c Ctx) error {
		return c.Render("home", Map{"Title": "Home", "Name": "Sujit"})
	})
	app.Get("/raw", func(c Ctx) error {
		return c.RenderWithoutLayout("home", Map{"Name": "Raw"})
	})
	base := startTestApp(t, app)
	resp, _ := http.Get(base + "/")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "<title>Home</title>") ||
		!strings.Contains(string(body), "<h1>Hello Sujit</h1>") {
		t.Fatalf("layout body: %s", body)
	}
	resp, _ = http.Get(base + "/raw")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "<html>") || !strings.Contains(string(body), "Raw") {
		t.Fatalf("raw body: %s", body)
	}
}
