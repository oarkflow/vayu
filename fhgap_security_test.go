package vayu

import (
	"strings"
	"testing"
	"time"
)

func TestFHGapHeaderInjection(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Get("/", func(c Ctx) error {
		c.Set("X-V", "a\r\nX-Injected: yes")
		c.Append("X-A", "b\nX-Injected: yes")
		c.Set("Bad Name", "v")
		c.SetCookie("n", "a; Domain=evil.test\r\nX-Injected: yes", 0)
		return c.SendString("ok")
	})
	app.Get("/redir", func(c Ctx) error { return c.Redirect("/x\r\nX-Injected: yes") })
	_, headers, _ := app.Fetch("GET", "/", nil, nil)
	for k, vs := range headers {
		if k == "X-Injected" {
			t.Fatalf("injected header present")
		}
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n") {
				t.Fatalf("CRLF in header %s: %q", k, v)
			}
			if strings.Contains(v, "; Domain=evil") {
				t.Fatalf("cookie attribute injection: %q", v)
			}
		}
	}
	_, h2, _ := app.Fetch("GET", "/redir", nil, nil)
	if loc := h2["Location"]; len(loc) > 0 && strings.ContainsAny(loc[0], "\r\n") {
		t.Fatalf("redirect CRLF: %q", loc)
	}
}

func TestFHGapPanicRecovered(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Get("/boom", func(c Ctx) error { panic("boom") })
	status, _, _ := app.Fetch("GET", "/boom", nil, nil)
	if status != 500 {
		t.Fatalf("panic status=%d want 500", status)
	}
}

func TestFHGapIPTrustedProxy(t *testing.T) {
	c := &ctx{remoteIP: "1.2.3.4", headers: map[string][]string{"x-forwarded-for": {"9.9.9.9"}}}
	if got := c.IP("10.0.0.1"); got != "1.2.3.4" {
		t.Fatalf("spoofed IP accepted: %s", got)
	}
	c2 := &ctx{remoteIP: "10.0.0.1", headers: map[string][]string{"x-forwarded-for": {"9.9.9.9, 10.0.0.2"}}}
	if got := c2.IP("10.0.0.0/8"); got != "9.9.9.9" {
		t.Fatalf("trusted CIDR walk: %s", got)
	}
}

func TestFHGapConstraints(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Get("/u/:id<uint>", func(c Ctx) error { return c.SendString("u") })
	app.Get("/r/:id<[0-9]+>", func(c Ctx) error { return c.SendString("r") })
	app.Get("/id/:id<uuid>", func(c Ctx) error { return c.SendString("id") })
	for path, want := range map[string]int{
		"/u/42": 200, "/u/zz!!": 404, "/u/-1": 404,
		"/r/123": 200, "/r/zz!!": 404,
		"/id/550e8400-e29b-41d4-a716-446655440000": 200,
		"/id/zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz": 404,
	} {
		status, _, _ := app.Fetch("GET", path, nil, nil)
		if status != want {
			t.Fatalf("%s status=%d want %d", path, status, want)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatalf("unknown constraint did not panic")
		}
	}()
	app.Get("/x/:id<bogus>", func(c Ctx) error { return nil })
}

func TestFHGapSessionAbsoluteTTL(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	store := app.Store()
	old := sessionPayload{Data: map[string]any{"k": "v"}, Created: time.Now().Add(-2 * time.Hour), Seen: time.Now()}
	StoreSetJSON(store, "sess:oldid", old, time.Hour)
	app.Use(app.Sessions(SessionConfig{TTL: time.Hour, Store: store}))
	app.Get("/", func(c Ctx) error {
		if c.Sess().Get("k") != nil {
			return c.SendString("leaked")
		}
		return c.SendString("fresh")
	})
	_, _, body := app.Fetch("GET", "/", map[string]string{"Cookie": "vayu_session=oldid"}, nil)
	if string(body) != "fresh" {
		t.Fatalf("absolute TTL not enforced: %s", body)
	}
}
