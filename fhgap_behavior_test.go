package vayu

import (
	"strings"
	"testing"
	"time"
)

func TestFHGapGlobalMiddlewareOnErrors(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	ran := 0
	app.Use(func(next Handler) Handler {
		return func(c Ctx) error { ran++; c.Set("X-Global", "1"); return next(c) }
	})
	app.Get("/ok", func(c Ctx) error { return c.SendString("ok") })
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/missing", 404},
		{"POST", "/ok", 405},
		{"OPTIONS", "/ok", 204},
	} {
		ran = 0
		resp := app.Test(TestRequest(tc.method, tc.path))
		if resp.Status != tc.want {
			t.Fatalf("%s %s status=%d want %d", tc.method, tc.path, resp.Status, tc.want)
		}
		if ran != 1 || resp.Headers["X-Global"] == nil {
			t.Fatalf("%s %s global middleware ran=%d headers=%v", tc.method, tc.path, ran, resp.Headers)
		}
	}
}

func TestFHGapOptionalParam(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Get("/opt/:id?", func(c Ctx) error { return c.SendString("id=" + c.Params("id")) })
	if r := app.Test(TestRequest("GET", "/opt")); r.Status != 200 || string(r.Body) != "id=" {
		t.Fatalf("/opt: %d %s", r.Status, r.Body)
	}
	if r := app.Test(TestRequest("GET", "/opt/3")); r.Status != 200 || string(r.Body) != "id=3" {
		t.Fatalf("/opt/3: %d %s", r.Status, r.Body)
	}
}

func TestFHGapConfigHandlersHostsSecure(t *testing.T) {
	app := New(Config{
		DisableStartupMessage: true,
		SecureByDefault:       true,
		AllowedHosts:          []string{"*.example.com", "good.test"},
		NotFoundHandler: func(c Ctx) error {
			c.Status(404)
			return c.SendString("custom404")
		},
		MethodNotAllowedHandler: func(c Ctx) error {
			c.Status(405)
			return c.SendString("custom405")
		},
	})
	app.Get("/ok", func(c Ctx) error { return c.SendString("ok") })
	req := TestRequest("GET", "/nope")
	req.Host = "good.test"
	r := app.Test(req)
	if string(r.Body) != "custom404" || r.Headers["X-Content-Type-Options"] == nil {
		t.Fatalf("404/secure: %s %v", r.Body, r.Headers)
	}
	req = TestRequest("POST", "/ok")
	req.Host = "a.example.com"
	if r := app.Test(req); string(r.Body) != "custom405" || r.Headers["Allow"] == nil {
		t.Fatalf("405: %s %v", r.Body, r.Headers)
	}
	req = TestRequest("GET", "/ok")
	req.Host = "evil.test"
	if r := app.Test(req); r.Status != 403 {
		t.Fatalf("host: %d", r.Status)
	}
}

func TestFHGapHandlerTimeout(t *testing.T) {
	app := New(Config{DisableStartupMessage: true, HandlerTimeout: 20 * time.Millisecond})
	app.Get("/slow", func(c Ctx) error { time.Sleep(200 * time.Millisecond); return c.SendString("late") })
	if r := app.Test(TestRequest("GET", "/slow")); r.Status != 504 {
		t.Fatalf("timeout status=%d body=%s", r.Status, r.Body)
	}
}

func TestFHGapValidation(t *testing.T) {
	type S struct {
		Name  string `validate:"required,alpha,len=3"`
		Age   int    `validate:"gte=18,lte=99,gt=17,lt=100"`
		URL   string `validate:"url"`
		ID    string `validate:"uuid"`
		Code  string `validate:"alphanum"`
		Num   string `validate:"numeric"`
		IP    string `validate:"ip"`
		CIDR  string `validate:"cidr"`
		When  string `validate:"datetime"`
		Pass  string `validate:"required"`
		Again string `validate:"eqfield=Pass"`
		Other string `validate:"nefield=Pass"`
		Kind  string
		Extra string `validate:"required_if=Kind special"`
	}
	good := S{Name: "Bob", Age: 30, URL: "https://x.test/a", ID: "550e8400-e29b-41d4-a716-446655440000",
		Code: "a1", Num: "3.5", IP: "10.0.0.1", CIDR: "10.0.0.0/8", When: "2026-12-23T00:00:00Z",
		Pass: "x", Again: "x", Other: "y", Kind: "normal"}
	if err := Validate(good); err != nil {
		t.Fatalf("good: %v", err)
	}
	bad := good
	bad.ID = "zz"
	bad.Again = "no"
	bad.Kind = "special"
	if err := Validate(bad); err == nil || !strings.Contains(err.Error(), "uuid") {
		t.Fatalf("bad: %v", err)
	}
	type U struct {
		X string `validate:"nosuchrule"`
	}
	if err := Validate(U{X: "a"}); err == nil || !strings.Contains(err.Error(), "unknown validation rule") {
		t.Fatalf("unknown rule must error: %v", err)
	}
}
