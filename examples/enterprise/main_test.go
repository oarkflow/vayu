package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
	"github.com/oarkflow/vayu/middlewares/webhook"
)

func TestEnterpriseAuthSecurityAndMiddlewares(t *testing.T) {
	app, _, serviceKey := newEnterpriseApp()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.ServeListener(ln) }()
	defer func() { _ = app.Shutdown(context.Background()) }()

	base := "http://" + ln.Addr().String()
	client := vayu.NewClient(vayu.ClientAllowPrivate(true))
	ctx := context.Background()

	// 0. Browser HTML (rendered via github.com/oarkflow/spl + layout), CSS & JS
	resHome, err := client.DoResponse(ctx, vayu.ClientRequest{Method: "GET", URL: base + "/"})
	if err != nil || resHome.Status != 200 || !strings.Contains(string(resHome.Body), "Enterprise Control Plane") || !strings.Contains(string(resHome.Body), "/assets/app.js") {
		t.Fatalf("GET / expected SPL rendered HTML, got %d %s (err=%v)", resHome.Status, string(resHome.Body), err)
	}
	if status, css, err := client.Get(base + "/assets/app.css"); err != nil || status != 200 || !strings.Contains(string(css), "--primary") {
		t.Fatalf("GET /assets/app.css expected 200, got %d (err=%v)", status, err)
	}
	if status, js, err := client.Get(base + "/assets/app.js"); err != nil || status != 200 || !strings.Contains(string(js), "/auth/login") {
		t.Fatalf("GET /assets/app.js expected 200, got %d (err=%v)", status, err)
	}

	// 1. Health, OpenAPI, OIDC, security.txt
	for _, path := range []string{"/healthz", "/openapi.json", "/.well-known/openid-configuration", "/.well-known/security.txt"} {
		status, _, err := client.Get(base + path)
		if err != nil || status != 200 {
			t.Fatalf("GET %s expected 200, got %d (err=%v)", path, status, err)
		}
	}

	// 2. Brute-force lockout after 3 failed logins
	for i := 0; i < 3; i++ {
		status, _, err := client.Post(base+"/auth/login", []byte(`{"username":"bob","password":"wrong"}`))
		if err != nil || status != 401 {
			t.Fatalf("bad login %d expected 401, got %d (err=%v)", i, status, err)
		}
	}
	if status, _, err := client.Post(base+"/auth/login", []byte(`{"username":"bob","password":"wrong"}`)); err != nil || status != 429 {
		t.Fatalf("4th login expected 429 lockout, got %d (err=%v)", status, err)
	}

	// 3. Valid login -> JWT
	status, body, err := client.Post(base+"/auth/login", []byte(`{"username":"alice","password":"s3cr3t!"}`))
	if err != nil || status != 200 {
		t.Fatalf("valid login expected 200, got %d %s (err=%v)", status, string(body), err)
	}
	var loginRes LoginRes
	if err := json.Unmarshal(body, &loginRes); err != nil || loginRes.Token == "" {
		t.Fatalf("login JSON parse failed: %v %s", err, string(body))
	}

	// 4. Protected GET /api/v1/invoices: requires JWT + X-Tenant-ID + RBAC
	resNoTenant, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "GET",
		URL:     base + "/api/v1/invoices",
		Headers: map[string]string{"Authorization": "Bearer " + loginRes.Token},
	})
	if err != nil || resNoTenant.Status != 400 {
		t.Fatalf("missing tenant expected 400, got %d (err=%v)", resNoTenant.Status, err)
	}

	resInv, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "GET",
		URL:    base + "/api/v1/invoices",
		Headers: map[string]string{
			"Authorization": "Bearer " + loginRes.Token,
			"X-Tenant-ID":   "acme",
		},
	})
	if err != nil || resInv.Status != 200 || !strings.Contains(string(resInv.Body), `"tenant":"acme"`) {
		t.Fatalf("GET /api/v1/invoices expected 200 acme, got %d %s (err=%v)", resInv.Status, string(resInv.Body), err)
	}

	// Conditional ETag -> 304
	if etag := resInv.Header("Etag"); etag != "" {
		res304, err := client.DoResponse(ctx, vayu.ClientRequest{
			Method: "GET",
			URL:    base + "/api/v1/invoices",
			Headers: map[string]string{
				"Authorization": "Bearer " + loginRes.Token,
				"X-Tenant-ID":   "acme",
				"If-None-Match": etag,
			},
		})
		if err != nil || res304.Status != 304 {
			t.Fatalf("Conditional expected 304, got %d (err=%v)", res304.Status, err)
		}
	}

	// 5. Policy blocks suspended tenant -> 403
	resPol, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/v1/invoices",
		Body:   []byte(`{"customer":"c1","amount":10}`),
		Headers: map[string]string{
			"Authorization": "Bearer " + loginRes.Token,
			"X-Tenant-ID":   "blocked-tenant",
		},
	})
	if err != nil || resPol.Status != 403 {
		t.Fatalf("Policy expected 403, got %d %s (err=%v)", resPol.Status, string(resPol.Body), err)
	}

	// 6. Create invoice (200) + RequestDedup on duplicate (409)
	resCreate, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/v1/invoices",
		Body:   []byte(`{"customer":"c1","amount":99.5}`),
		Headers: map[string]string{
			"Authorization":     "Bearer " + loginRes.Token,
			"X-Tenant-ID":       "acme",
			"X-Idempotency-Key": "idem-1",
		},
	})
	if err != nil || resCreate.Status != 200 || !strings.Contains(string(resCreate.Body), `"id":"inv_100"`) {
		t.Fatalf("POST /api/v1/invoices expected 200, got %d %s (err=%v)", resCreate.Status, string(resCreate.Body), err)
	}
	resDup, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/api/v1/invoices",
		Body:   []byte(`{"customer":"c1","amount":99.5}`),
		Headers: map[string]string{
			"Authorization":     "Bearer " + loginRes.Token,
			"X-Tenant-ID":       "acme",
			"X-Idempotency-Key": "idem-1",
		},
	})
	if err != nil || resDup.Status != 409 {
		t.Fatalf("RequestDedup expected 409, got %d (err=%v)", resDup.Status, err)
	}

	// 7. Logout revokes JWT via TokenBlacklist -> subsequent call 401
	resLogout, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "POST",
		URL:     base + "/auth/logout",
		Headers: map[string]string{"Authorization": "Bearer " + loginRes.Token},
	})
	if err != nil || resLogout.Status != 200 {
		t.Fatalf("logout expected 200, got %d (err=%v)", resLogout.Status, err)
	}
	resAfterLogout, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "GET",
		URL:    base + "/api/v1/invoices",
		Headers: map[string]string{
			"Authorization": "Bearer " + loginRes.Token,
			"X-Tenant-ID":   "acme",
		},
	})
	if err != nil || resAfterLogout.Status != 401 {
		t.Fatalf("revoked JWT expected 401, got %d (err=%v)", resAfterLogout.Status, err)
	}

	// 8. API Key Auth
	resKey, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method:  "GET",
		URL:     base + "/internal/status",
		Headers: map[string]string{"X-API-Key": serviceKey},
	})
	if err != nil || resKey.Status != 200 || !strings.Contains(string(resKey.Body), "service-worker") {
		t.Fatalf("APIKeyAuth expected 200, got %d %s (err=%v)", resKey.Status, string(resKey.Body), err)
	}

	// 9. Signed Webhook + ReplayGuard
	whBody := []byte(`{"event":"invoice.paid"}`)
	whSig := webhook.Sign("whsec_enterprise", whBody)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	resWH, err := client.DoResponse(ctx, vayu.ClientRequest{
		Method: "POST",
		URL:    base + "/webhooks/events",
		Body:   whBody,
		Headers: map[string]string{
			"X-Webhook-Signature": whSig,
			"X-Nonce":             "wh-nonce-1",
			"X-Timestamp":         ts,
		},
	})
	if err != nil || resWH.Status != 200 {
		t.Fatalf("WebhookVerify expected 200, got %d %s (err=%v)", resWH.Status, string(resWH.Body), err)
	}
}
