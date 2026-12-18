package vayu

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestBuiltinTCPGuardAndInterchangeableBusinessRules(t *testing.T) {
	app := New(Config{
		Reactor:               "goroutine",
		DisableStartupMessage: true,
		TCPGuard: NewBuiltinTCPGuard(BuiltinTCPGuardConfig{
			BlockedCountries: []string{"KP"},
			MaxAmount:        1000,
			BusinessRules: []TCPGuardBusinessRule{
				{
					Name:      "require-tenant-on-admin",
					Effect:    "block",
					Status:    403,
					Reason:    "tenant header required for admin operations",
					RiskScore: 75,
					Match: func(req TCPGuardRequest) bool {
						return strings.HasPrefix(req.Path, "/admin") && req.TenantID == ""
					},
				},
			},
		}),
	})
	app.Use(app.TCPGuardMiddleware())
	app.Post("/orders", func(c Ctx) error {
		return c.JSON(Map{"ok": true})
	})
	app.Get("/admin/panel", func(c Ctx) error {
		return c.JSON(Map{"admin": true})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	base := "http://" + ln.Addr().String()
	client := NewClient(ClientAllowPrivate(true))

	if st, _, err := client.Post(base+"/orders", []byte(`{"amount":250}`)); err != nil || st != 200 {
		t.Fatalf("expected 200 for valid order, got %d (err=%v)", st, err)
	}
	if st, body, err := client.Post(base+"/orders", []byte(`{"amount":2500}`)); err != nil || st != 403 || !strings.Contains(string(body), "business-max-amount") {
		t.Fatalf("expected 403 business-max-amount, got %d %s (err=%v)", st, string(body), err)
	}
	if st, _, err := client.Get(base + "/admin/panel"); err != nil || st != 403 {
		t.Fatalf("expected 403 for missing tenant on /admin, got %d (err=%v)", st, err)
	}
	if res, err := client.DoResponse(context.Background(), ClientRequest{
		Method:  "GET",
		URL:     base + "/admin/panel",
		Headers: map[string]string{"X-Tenant-ID": "acme"},
	}); err != nil || res.Status != 200 {
		t.Fatalf("expected 200 with X-Tenant-ID, got %d (err=%v)", res.Status, err)
	}

	// Swap interchangeable TCPGuard at runtime
	app.SetTCPGuard(TCPGuardFunc(func(_ context.Context, req TCPGuardRequest) (TCPGuardDecision, error) {
		if req.Path == "/orders" {
			return TCPGuardDecision{Effect: "throttle", Allowed: false, Status: 429, Reason: "custom guard throttle"}, nil
		}
		return TCPGuardDecision{Effect: "allow", Allowed: true, Status: 200}, nil
	}))
	if st, _, err := client.Post(base+"/orders", []byte(`{"amount":10}`)); err != nil || st != 429 {
		t.Fatalf("expected 429 from custom TCPGuard, got %d (err=%v)", st, err)
	}
}
