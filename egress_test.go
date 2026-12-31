package vayu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Rebinding regression: resolver answers public first, private on
// any later call. Fetch must resolve once, dial the pinned public
// IP, and never dial the private answer.
func TestEgressRebindingPinnedIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok:"+r.Host)
	}))
	defer srv.Close()
	srvAddr := strings.TrimPrefix(srv.URL, "http://")

	var resolves atomic.Int32
	var dialed atomic.Value // string
	policy := EgressPolicy{
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			if resolves.Add(1) == 1 {
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			}
			return []net.IP{net.ParseIP("127.0.0.1")}, nil // rebind attempt
		},
		DialContext: func(ctx context.Context, network, pinned string) (net.Conn, error) {
			dialed.Store(pinned)
			var d net.Dialer
			return d.DialContext(ctx, network, srvAddr)
		},
	}
	_, port, _ := net.SplitHostPort(srvAddr)
	resp, err := Fetch(context.Background(), policy, FetchReq{URL: "http://rebind.example:" + port + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "ok:rebind.example:"+port {
		t.Fatalf("Host not preserved: %q", resp.Body)
	}
	if got := dialed.Load(); got != "93.184.216.34:"+port {
		t.Fatalf("dialed %v, want pinned public IP", got)
	}
	if resolves.Load() != 1 {
		t.Fatalf("resolver called %d times, want exactly 1 (no re-resolution)", resolves.Load())
	}
}

// Mixed public+private answers poison the name; metadata always denied.
func TestEgressMixedAndMetadataDenied(t *testing.T) {
	for _, ips := range [][]net.IP{
		{net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.5")},
		{net.ParseIP("169.254.169.254")},
		{net.ParseIP("fd00:ec2::254")},
	} {
		policy := EgressPolicy{Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return ips, nil
		}}
		_, err := Fetch(context.Background(), policy, FetchReq{URL: "http://x.example/"})
		if !errors.Is(err, ErrEgressDenied) {
			t.Fatalf("ips %v: err=%v, want ErrEgressDenied", ips, err)
		}
	}
	// Literal metadata IP denied without any resolution.
	if _, err := Fetch(context.Background(), EgressPolicy{}, FetchReq{URL: "http://169.254.169.254/latest/meta-data/"}); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("metadata literal: %v", err)
	}
}

// Redirect to a private target is revalidated and blocked; the
// private address is never dialed.
func TestEgressRedirectToPrivateBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://internal.example/admin", http.StatusFound)
	}))
	defer srv.Close()
	srvAddr := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := net.SplitHostPort(srvAddr)

	var dials atomic.Int32
	policy := EgressPolicy{
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			if host == "internal.example" {
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
		DialContext: func(ctx context.Context, network, pinned string) (net.Conn, error) {
			dials.Add(1)
			if strings.HasPrefix(pinned, "127.") {
				t.Errorf("dialed private redirect target %s", pinned)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, srvAddr)
		},
	}
	_, err := Fetch(context.Background(), policy, FetchReq{URL: "http://public.example:" + port + "/"})
	if err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("redirect to private: err=%v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials=%d, want 1 (only the public hop)", dials.Load())
	}
}

// Credentials are stripped on origin-changing redirects, kept same-origin.
func TestEgressCredentialStripOnOriginChange(t *testing.T) {
	var seenAuth, seenCookie, seenKey atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		seenCookie.Store(r.Header.Get("Cookie"))
		seenKey.Store(r.Header.Get("X-Custom-Secret"))
		fmt.Fprint(w, "done")
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	_, tport, _ := net.SplitHostPort(targetAddr)

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		if r.URL.Path == "/final" {
			seenAuth.Store("same:" + r.Header.Get("Authorization"))
			fmt.Fprint(w, "same")
			return
		}
		http.Redirect(w, r, "http://other.example:"+tport+"/", http.StatusFound)
	}))
	defer redir.Close()
	redirAddr := strings.TrimPrefix(redir.URL, "http://")
	_, rport, _ := net.SplitHostPort(redirAddr)

	policy := EgressPolicy{
		SensitiveHeaders: []string{"X-Custom-Secret"},
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
		DialContext: func(ctx context.Context, network, pinned string) (net.Conn, error) {
			var d net.Dialer
			if strings.HasSuffix(pinned, ":"+tport) {
				return d.DialContext(ctx, network, targetAddr)
			}
			return d.DialContext(ctx, network, redirAddr)
		},
	}
	hdr := map[string]string{"Authorization": "Bearer s3cr3t", "Cookie": "sid=1", "X-Custom-Secret": "k"}
	if _, err := Fetch(context.Background(), policy, FetchReq{URL: "http://a.example:" + rport + "/", Headers: hdr}); err != nil {
		t.Fatal(err)
	}
	if seenAuth.Load() != "" || seenCookie.Load() != "" || seenKey.Load() != "" {
		t.Fatalf("credentials leaked cross-origin: auth=%v cookie=%v key=%v",
			seenAuth.Load(), seenCookie.Load(), seenKey.Load())
	}
	if _, err := Fetch(context.Background(), policy, FetchReq{URL: "http://a.example:" + rport + "/same", Headers: hdr}); err != nil {
		t.Fatal(err)
	}
	if seenAuth.Load() != "same:Bearer s3cr3t" {
		t.Fatalf("same-origin redirect lost credentials: %v", seenAuth.Load())
	}
	// Pagination helper agrees.
	out := StripCredentialsForOrigin(hdr, "https://api.example/v1", "https://evil.example/v1")
	if len(out) != 1 { // only X-Custom-Secret remains (not in default set)
		if _, ok := out["Authorization"]; ok {
			t.Fatal("StripCredentialsForOrigin kept Authorization")
		}
	}
	if got := StripCredentialsForOrigin(hdr, "https://api.example/v1", "https://api.example/v2"); len(got) != 3 {
		t.Fatalf("same-origin strip removed headers: %v", got)
	}
}

func TestEgressAllowlistAndCapAndDowngrade(t *testing.T) {
	policy := EgressPolicy{AllowedHosts: []string{"*.example.com"}}
	if _, err := Fetch(context.Background(), policy, FetchReq{URL: "http://evil.test/"}); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("allowlist: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", 100))
	}))
	defer srv.Close()
	if _, err := Fetch(context.Background(), EgressPolicy{AllowPrivate: true, MaxBytes: 10},
		FetchReq{URL: srv.URL}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("cap: %v", err)
	}
	// https -> http downgrade refused at redirect check.
	p := EgressPolicy{AllowPrivate: true}
	req, _ := http.NewRequest("GET", "http://a.example/", nil)
	via, _ := http.NewRequest("GET", "https://a.example/", nil)
	if err := p.checkRedirect(req, []*http.Request{via}); err == nil {
		t.Fatal("downgrade allowed")
	}
	_ = time.Now
}
