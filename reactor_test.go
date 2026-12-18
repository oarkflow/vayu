package vayu

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEpollReactor(t *testing.T) {
	app := New(Config{Reactor: "epoll", Cells: 2})
	app.Get("/", func(c Ctx) error { return c.JSON(Map{"engine": "epoll"}) })
	app.Post("/echo", func(c Ctx) error { return c.SendBytes(c.Body()) })
	app.Query("/search", func(c Ctx) error { return c.JSON(Map{"q": c.JSONData()}) })
	base := startTestApp(t, app)

	if code, body, _ := doReq(t, "GET", base+"/", "", nil); code != 200 || !strings.Contains(body, "epoll") {
		t.Fatalf("epoll GET: %d %s", code, body)
	}
	if code, body, _ := doReq(t, "POST", base+"/echo", "hello epoll", nil); code != 200 || body != "hello epoll" {
		t.Fatalf("epoll POST: %d %q", code, body)
	}
	if code, body, _ := doReq(t, "QUERY", base+"/search", `{"x":1}`, nil); code != 200 || !strings.Contains(body, `"x":1`) {
		t.Fatalf("epoll QUERY: %d %s", code, body)
	}
	// Keep-alive: two requests on one raw connection.
	addr := strings.TrimPrefix(base, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		status, err := br.ReadString('\n')
		if err != nil || !strings.Contains(status, "200") {
			t.Fatalf("keepalive %d status: %q %v", i, status, err)
		}
		// headers + body by content-length
		clen := 0
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				fmt.Sscanf(strings.TrimSpace(line[15:]), "%d", &clen)
			}
			if line == "\r\n" {
				break
			}
		}
		body := make([]byte, clen)
		if _, err := io.ReadFull(br, body); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), "epoll") {
			t.Fatalf("keepalive body: %s", body)
		}
	}
	// Concurrency.
	var wg sync.WaitGroup
	var failures int64
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, _ := doReq(t, "GET", base+"/", "", nil)
			if code != 200 {
				atomic.AddInt64(&failures, 1)
			}
		}()
	}
	wg.Wait()
	if failures != 0 {
		t.Fatalf("epoll concurrent failures: %d", failures)
	}
	// Chunked request body through reactor.
	conn2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	fmt.Fprintf(conn2, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	out, _ := io.ReadAll(conn2)
	if !strings.Contains(string(out), "hello") {
		t.Fatalf("epoll chunked: %s", out)
	}
}

func TestDurableResume(t *testing.T) {
	dir := t.TempDir()
	app := New()
	if err := app.EnableJournal(dir); err != nil {
		t.Fatal(err)
	}
	var aRuns, bRuns int64
	failB := int64(1)
	app.RegisterNode("custom.a", func(c Ctx) error { atomic.AddInt64(&aRuns, 1); return nil })
	app.RegisterNode("custom.b", func(c Ctx) error {
		atomic.AddInt64(&bRuns, 1)
		if atomic.LoadInt64(&failB) == 1 {
			return fmt.Errorf("boom")
		}
		return nil
	})
	def, err := app.LoadWorkflowJSON([]byte(`{"name":"resumable",
	  "triggers":[{"type":"http.route","method":"POST","path":"/r"}],
	  "nodes":[{"name":"A","type":"custom.a"},{"name":"B","type":"custom.b"},
	           {"name":"Done","type":"http.respond","config":{"status":200,"body":{"ok":true}}}],
	  "edges":[{"from":"A","to":"B"},{"from":"B","to":"Done"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	base := startTestApp(t, app)
	if code, _, _ := doReq(t, "POST", base+"/r", `{}`, nil); code != 500 {
		t.Fatalf("first run should fail at B, got %d", code)
	}
	execs := app.Executions()
	if len(execs) != 1 {
		t.Fatalf("executions: %d", len(execs))
	}
	// Resume: A must be skipped, B re-runs and now succeeds.
	atomic.StoreInt64(&failB, 0)
	c := newCtx(app)
	c.method = "POST"
	if err := app.ResumeWorkflow(c, def, execs[0].ID); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if atomic.LoadInt64(&aRuns) != 1 {
		t.Fatalf("A re-ran on resume (runs=%d), should be skipped", aRuns)
	}
	if atomic.LoadInt64(&bRuns) != 2 {
		t.Fatalf("B should run twice total, got %d", bRuns)
	}
}

func TestACMEJWSAndChallenge(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ac := &acmeClient{key: key, nonce: "test-nonce", tokens: map[string]string{}}
	body, err := ac.signJWS("https://ca.example/new-order", []byte(`{"identifiers":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(jws.Signature)
	if err != nil || len(sig) != 64 {
		t.Fatalf("jws signature len: %d %v", len(sig), err)
	}
	hash := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&key.PublicKey, hash[:], r, s) {
		t.Fatal("JWS signature does not verify")
	}
	if thumb := acmeThumbprint(key); len(thumb) != 43 {
		t.Fatalf("thumbprint length: %d", len(thumb))
	}
	// Challenge handler serves key authorization.
	app := New()
	app.acme = ac
	ac.tokens["tok123"] = "tok123." + acmeThumbprint(key)
	app.Get("/.well-known/acme-challenge/*token", app.ACMEChallengeHandler())
	base := startTestApp(t, app)
	code, respBody, _ := doReq(t, "GET", base+"/.well-known/acme-challenge/tok123", "", nil)
	if code != 200 || !strings.HasPrefix(respBody, "tok123.") {
		t.Fatalf("acme challenge: %d %q", code, respBody)
	}
}

func TestFragmentCacheAndEditorDrag(t *testing.T) {
	app := New()
	dir := t.TempDir()
	if err := writeFile(dir+"/card.html", `{{define "card"}}<div>{{.Text}}</div>{{end}}`); err != nil {
		t.Fatal(err)
	}
	if err := app.Templates(dir + "/*.html"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	app.Get("/card", func(c Ctx) error {
		calls++
		return c.RenderCached("card", Map{"Text": "cached-card"}, time.Minute)
	})
	app.MountAdmin("/admin")
	base := startTestApp(t, app)
	_, body1, hdr1 := doReq(t, "GET", base+"/card", "", nil)
	_, body2, hdr2 := doReq(t, "GET", base+"/card", "", nil)
	if body1 != body2 || hdr1.Get("X-Fragment-Cache") != "miss" ||
		hdr2.Get("X-Fragment-Cache") != "hit" {
		t.Fatalf("fragment cache: %q %q %q %q", body1, body2,
			hdr1.Get("X-Fragment-Cache"), hdr2.Get("X-Fragment-Cache"))
	}
	app.InvalidateFragment("card")
	_, _, hdr3 := doReq(t, "GET", base+"/card", "", nil)
	if hdr3.Get("X-Fragment-Cache") != "miss" {
		t.Fatal("fragment invalidation failed")
	}
	_, editor, _ := doReq(t, "GET", base+"/admin/ui", "", nil)
	for _, want := range []string{"data-node", "addNode", "id=\"b-save\"", "dragstart"} {
		if !strings.Contains(editor, want) {
			t.Fatalf("editor missing %q", want)
		}
	}
}
