package vayu

import (
	"net/http"
	"testing"
)

// Conformance smoke: methods, headers, status, transport registry.
func TestConformanceBasics(t *testing.T) {
	app := New(Config{Transport: "memory"})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	app.Query("/q", func(c Ctx) error { return c.SendString("query") })
	if err := app.Start(":0"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "/", nil)
	if resp := app.Test(req); resp.Status != 200 {
		t.Fatalf("GET / = %d", resp.Status)
	}
	req, _ = http.NewRequest("QUERY", "/q", nil)
	if resp := app.Test(req); resp.Status != 200 {
		t.Fatalf("QUERY /q = %d", resp.Status)
	}
	found := false
	for _, n := range Transports() {
		if n == "memory" {
			found = true
		}
	}
	if !found {
		t.Fatal("memory transport not registered")
	}
}
