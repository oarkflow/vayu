package cluster

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu"
)

func TestHopSpoofRejectedAndSignedForwardStripsCredentials(t *testing.T) {
	secret := []byte("cluster-shared-secret")
	var sawAuth, sawCookie, sawHop string
	peer := vayu.New(vayu.Config{DisableSignals: true})
	peer.Use(HopGuard(HopConfig{Secret: secret, RequireProof: true}))
	peer.Get("/items", func(c vayu.Ctx) error {
		sawAuth, sawCookie = c.Get("Authorization"), c.Get("Cookie")
		if p, ok := TrustedHop(c); ok {
			sawHop = "trusted"
			_ = p
		}
		return c.SendString("peer-ok")
	})
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequest(r.Method, r.URL.Path, r.Body)
		for k, vs := range r.Header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp := peer.Test(req)
		w.WriteHeader(resp.Status)
		_, _ = w.Write(resp.Body)
	}))
	defer peerSrv.Close()

	// Spoofed hop/fence headers without proof: rejected.
	req, _ := http.NewRequest("GET", "/items", nil)
	req.Header.Set(HeaderHop, "1")
	req.Header.Set(HeaderFence, "99")
	if resp := peer.Test(req); resp.Status != 403 {
		t.Fatalf("spoofed hop headers accepted: %d %s", resp.Status, resp.String())
	}
	// No proof at all under RequireProof: rejected.
	req, _ = http.NewRequest("GET", "/items", nil)
	if resp := peer.Test(req); resp.Status != 403 {
		t.Fatalf("proof-less request accepted: %d", resp.Status)
	}

	// Signed forward over https-only enforcement: http target refused
	// unless AllowPlaintext explicit.
	app := vayu.New(vayu.Config{DisableSignals: true})
	strict := NewForwarder(2*time.Second, ForwarderSecret(secret))
	app.Get("/strict", func(c vayu.Ctx) error { return strict.Forward(c, peerSrv.URL, 7) })
	req, _ = http.NewRequest("GET", "/strict", nil)
	if resp := app.Test(req); !strings.Contains(resp.String(), "https") && resp.Status == 200 {
		t.Fatalf("signed plaintext forwarding allowed: %d %s", resp.Status, resp.String())
	}

	fwd := NewForwarder(2*time.Second, ForwarderHop(HopConfig{Secret: secret, AllowPlaintext: true}))
	app.Get("/items", func(c vayu.Ctx) error { return fwd.Forward(c, peerSrv.URL, 7) })
	req, _ = http.NewRequest("GET", "/items", nil)
	req.Header.Set("Authorization", "Bearer user-token")
	req.Header.Set("Cookie", "sid=abc")
	resp := app.Test(req)
	if resp.Status != 200 || resp.String() != "peer-ok" {
		t.Fatalf("signed forward failed: %d %s", resp.Status, resp.String())
	}
	if sawAuth != "" || sawCookie != "" {
		t.Fatalf("credentials crossed to peer: auth=%q cookie=%q", sawAuth, sawCookie)
	}
	if sawHop != "trusted" {
		t.Fatal("peer did not see verified hop proof")
	}
}
