package vayu

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsProtocolEventsAndGauges(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.MountMetrics("/metrics")
	app.CountEvent("websocket_upgrades", 2)
	app.CountEvent("websocket_upgrades", 1)
	app.CountEvent("http3_connections", 1)
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:4000" // internal surface: loopback-or-auth
	r := app.Test(req)
	body := string(r.Body)
	for _, want := range []string{
		`vayu_protocol_events_total{event="websocket_upgrades"} 3`,
		`vayu_protocol_events_total{event="http3_connections"} 1`,
		"vayu_in_flight_requests ",
		"vayu_draining 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
}

func TestMetricsRouteLabelCardinalityBounded(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Use(app.MetricsMiddleware())
	app.Get("/u/:id", func(c Ctx) error { return c.SendString("x") })
	app.MountMetrics("/metrics")
	for _, p := range []string{"/u/1", "/u/2", "/scan/a", "/scan/b%22%0Ainjected"} {
		app.Test(httptest.NewRequest("GET", p, nil))
	}
	mreq := httptest.NewRequest("GET", "/metrics", nil)
	mreq.RemoteAddr = "127.0.0.1:4000"
	body := string(app.Test(mreq).Body)
	if strings.Contains(body, "/scan/") || strings.Contains(body, "injected") {
		t.Fatalf("raw paths leaked into labels:\n%s", body)
	}
	if !strings.Contains(body, `route="GET /u/:id"} 2`) {
		t.Fatalf("unexpected route labels:\n%s", body)
	}
}

func TestStatsAndIntrospectionAreLoopbackOnly(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.MountStats("/ops").MountCompliance("business").MountAdminDashboard()
	for _, p := range []string{"/ops/stats", "/ops/pprof/heap", "/_vayu/routes", "/_vayu/compliance", "/admin"} {
		req := httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "203.0.113.9:4000"
		if st := app.Test(req).Status; st != 403 {
			t.Errorf("%s reachable from remote address: %d", p, st)
		}
		req = httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "127.0.0.1:4000"
		if st := app.Test(req).Status; st != 200 {
			t.Errorf("%s from loopback: %d", p, st)
		}
	}
}
