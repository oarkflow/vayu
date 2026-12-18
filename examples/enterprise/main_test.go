package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu/json"
	"github.com/oarkflow/vayu/middlewares"
)

func TestEnterpriseAuthSecurityAndMiddlewares(t *testing.T) {
	app, _, serviceKey := newEnterpriseApp()
	defer func() { _ = app.Shutdown(context.Background()) }()

	// 1. Health, OpenAPI, OIDC, security.txt
	for _, path := range []string{"/healthz", "/openapi.json", "/.well-known/openid-configuration", "/.well-known/security.txt"} {
		req, _ := http.NewRequest("GET", path, nil)
		if r := app.Test(req); r.Status != 200 {
			t.Fatalf("GET %s expected 200, got %d", path, r.Status)
		}
	}

	// 2. Brute-force lockout after 3 failed logins
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("POST", "/auth/login", strings.NewReader(`{"username":"bob","password":"wrong"}`))
		if r := app.Test(req); r.Status != 401 {
			t.Fatalf("bad login %d expected 401, got %d", i, r.Status)
		}
	}
	reqLocked, _ := http.NewRequest("POST", "/auth/login", strings.NewReader(`{"username":"bob","password":"wrong"}`))
	if r := app.Test(reqLocked); r.Status != 429 {
		t.Fatalf("4th login expected 429 lockout, got %d", r.Status)
	}

	// 3. Valid login -> JWT
	reqLogin, _ := http.NewRequest("POST", "/auth/login", strings.NewReader(`{"username":"alice","password":"s3cr3t!"}`))
	respLogin := app.Test(reqLogin)
	if respLogin.Status != 200 {
		t.Fatalf("valid login expected 200, got %d %s", respLogin.Status, respLogin.String())
	}
	var loginRes LoginRes
	if err := json.Unmarshal(respLogin.Body, &loginRes); err != nil || loginRes.Token == "" {
		t.Fatalf("login JSON parse failed: %v %s", err, respLogin.String())
	}

	// 4. Protected GET /api/v1/invoices: requires JWT + X-Tenant-ID + RBAC
	reqNoTenant, _ := http.NewRequest("GET", "/api/v1/invoices", nil)
	reqNoTenant.Header.Set("Authorization", "Bearer "+loginRes.Token)
	if r := app.Test(reqNoTenant); r.Status != 400 {
		t.Fatalf("missing tenant expected 400, got %d", r.Status)
	}

	reqInv, _ := http.NewRequest("GET", "/api/v1/invoices", nil)
	reqInv.Header.Set("Authorization", "Bearer "+loginRes.Token)
	reqInv.Header.Set("X-Tenant-ID", "acme")
	respInv := app.Test(reqInv)
	if respInv.Status != 200 || !strings.Contains(respInv.String(), `"tenant":"acme"`) {
		t.Fatalf("GET /api/v1/invoices expected 200 acme, got %d %s", respInv.Status, respInv.String())
	}

	// Conditional ETag -> 304
	if etag := respInv.Headers["Etag"]; len(etag) > 0 {
		req304, _ := http.NewRequest("GET", "/api/v1/invoices", nil)
		req304.Header.Set("Authorization", "Bearer "+loginRes.Token)
		req304.Header.Set("X-Tenant-ID", "acme")
		req304.Header.Set("If-None-Match", etag[0])
		if r := app.Test(req304); r.Status != 304 {
			t.Fatalf("Conditional expected 304, got %d", r.Status)
		}
	}

	// 5. Policy blocks suspended tenant -> 403
	reqPol, _ := http.NewRequest("POST", "/api/v1/invoices", strings.NewReader(`{"customer":"c1","amount":10}`))
	reqPol.Header.Set("Authorization", "Bearer "+loginRes.Token)
	reqPol.Header.Set("X-Tenant-ID", "blocked-tenant")
	if r := app.Test(reqPol); r.Status != 403 {
		t.Fatalf("Policy expected 403, got %d %s", r.Status, r.String())
	}

	// 6. Create invoice (200) + RequestDedup on duplicate (409)
	reqCreate, _ := http.NewRequest("POST", "/api/v1/invoices", strings.NewReader(`{"customer":"c1","amount":99.5}`))
	reqCreate.Header.Set("Authorization", "Bearer "+loginRes.Token)
	reqCreate.Header.Set("X-Tenant-ID", "acme")
	reqCreate.Header.Set("X-Idempotency-Key", "idem-1")
	if r := app.Test(reqCreate); r.Status != 200 || !strings.Contains(r.String(), `"id":"inv_100"`) {
		t.Fatalf("POST /api/v1/invoices expected 200, got %d %s", r.Status, r.String())
	}
	reqDup, _ := http.NewRequest("POST", "/api/v1/invoices", strings.NewReader(`{"customer":"c1","amount":99.5}`))
	reqDup.Header.Set("Authorization", "Bearer "+loginRes.Token)
	reqDup.Header.Set("X-Tenant-ID", "acme")
	reqDup.Header.Set("X-Idempotency-Key", "idem-1")
	if r := app.Test(reqDup); r.Status != 409 {
		t.Fatalf("RequestDedup expected 409, got %d", r.Status)
	}

	// 7. Logout revokes JWT via TokenBlacklist -> subsequent call 401
	reqLogout, _ := http.NewRequest("POST", "/auth/logout", nil)
	reqLogout.Header.Set("Authorization", "Bearer "+loginRes.Token)
	if r := app.Test(reqLogout); r.Status != 200 {
		t.Fatalf("logout expected 200, got %d", r.Status)
	}
	reqAfterLogout, _ := http.NewRequest("GET", "/api/v1/invoices", nil)
	reqAfterLogout.Header.Set("Authorization", "Bearer "+loginRes.Token)
	reqAfterLogout.Header.Set("X-Tenant-ID", "acme")
	if r := app.Test(reqAfterLogout); r.Status != 401 {
		t.Fatalf("revoked JWT expected 401, got %d", r.Status)
	}

	// 8. API Key Auth
	reqKey, _ := http.NewRequest("GET", "/internal/status", nil)
	reqKey.Header.Set("X-API-Key", serviceKey)
	if r := app.Test(reqKey); r.Status != 200 || !strings.Contains(r.String(), "service-worker") {
		t.Fatalf("APIKeyAuth expected 200, got %d %s", r.Status, r.String())
	}

	// 9. Signed Webhook + ReplayGuard
	whBody := []byte(`{"event":"invoice.paid"}`)
	whSig := middlewares.SignWebhook("whsec_enterprise", whBody)
	ts := fmt.Sprintf("%d", time.Now().Unix())
	reqWH, _ := http.NewRequest("POST", "/webhooks/events", strings.NewReader(string(whBody)))
	reqWH.Header.Set("X-Webhook-Signature", whSig)
	reqWH.Header.Set("X-Nonce", "wh-nonce-1")
	reqWH.Header.Set("X-Timestamp", ts)
	if r := app.Test(reqWH); r.Status != 200 {
		t.Fatalf("WebhookVerify expected 200, got %d %s", r.Status, r.String())
	}
}
