package vayu

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func startTestApp(t *testing.T, app *App) string {
	t.Helper()
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
	})
	return "http://" + app.Addr()
}

func doReq(t *testing.T, method, url, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestRouterParamsConstraintsWildcard(t *testing.T) {
	app := New()
	app.Get("/users/:id<int>", func(c Ctx) error { return c.SendString("user " + c.Params("id")) })
	app.Get("/users/new", func(c Ctx) error { return c.SendString("new user") })
	app.Get("/files/*path", func(c Ctx) error { return c.SendString("file " + c.Params("path")) })
	base := startTestApp(t, app)

	if code, body, _ := doReq(t, "GET", base+"/users/42", "", nil); code != 200 || body != "user 42" {
		t.Fatalf("param route: %d %q", code, body)
	}
	if code, body, _ := doReq(t, "GET", base+"/users/new", "", nil); code != 200 || body != "new user" {
		t.Fatalf("static beats param: %d %q", code, body)
	}
	if code, _, _ := doReq(t, "GET", base+"/users/abc", "", nil); code != 404 {
		t.Fatalf("constraint int should 404, got %d", code)
	}
	if code, body, _ := doReq(t, "GET", base+"/files/a/b.txt", "", nil); code != 200 || body != "file a/b.txt" {
		t.Fatalf("wildcard: %d %q", code, body)
	}
	if code, _, hdr := doReq(t, "POST", base+"/users/42", "", nil); code != 405 ||
		!strings.Contains(hdr.Get("Allow"), "GET") {
		t.Fatalf("405 + Allow expected, got %d %q", code, hdr.Get("Allow"))
	}
	if code, body, _ := doReq(t, "HEAD", base+"/users/42", "", nil); code != 200 || body != "" {
		t.Fatalf("auto HEAD: %d %q", code, body)
	}
}

func TestAllMethods(t *testing.T) {
	app := New()
	echo := func(c Ctx) error {
		cc := c.(*ctx)
		return c.JSON(Map{"method": cc.method})
	}
	app.Query("/echo", echo)
	app.Exchange("/echo", echo)
	app.Propfind("/echo", echo)
	app.RegisterMethod("FROBNICATE", Method{Idempotent: true, Body: BodyRequired})
	app.Method("FROBNICATE", "/echo", echo)
	base := startTestApp(t, app)
	for _, m := range []string{"QUERY", "EXCHANGE", "PROPFIND", "FROBNICATE"} {
		code, body, _ := doReq(t, m, base+"/echo", `{"x":1}`, nil)
		if code != 200 || !strings.Contains(body, m) {
			t.Fatalf("%s: %d %s", m, code, body)
		}
	}
	if info, ok := app.MethodInfo("QUERY"); !ok || !info.Safe || !info.Idempotent {
		t.Fatalf("QUERY semantics wrong: %+v", info)
	}
}

func TestWorkflowBranchParallelRetry(t *testing.T) {
	app := New()
	attempts := 0
	app.Flow("checkout").
		Then(Named("validate", ValidateRequired("total"))).
		If("{{ $json.total > 0 }}",
			func(c Ctx) error { c.Var("branch", "positive"); return nil },
			func(c Ctx) error { return Err(400, "bad total") }).
		Parallel(AllMustSucceed,
			Named("a", func(c Ctx) error { c.Var("a", 1); return nil }),
			Named("flaky", RetryNode(3, time.Millisecond, func(c Ctx) error {
				attempts++
				if attempts < 3 {
					return fmt.Errorf("try again")
				}
				return nil
			}))).
		Respond(201, func(c Ctx) any {
			return Map{"branch": c.Var("branch"), "a": c.Var("a")}
		}).
		On("POST", "/checkout")
	base := startTestApp(t, app)

	code, body, _ := doReq(t, "POST", base+"/checkout", `{"total": 50}`, nil)
	if code != 201 || !strings.Contains(body, "positive") {
		t.Fatalf("workflow happy path: %d %s", code, body)
	}
	code, _, _ = doReq(t, "POST", base+"/checkout", `{"total": 0}`, nil)
	if code != 400 {
		t.Fatalf("workflow branch false should 400, got %d", code)
	}
	execs := app.Executions()
	if len(execs) != 2 || execs[0].Status != "succeeded" || len(execs[0].Steps) == 0 {
		t.Fatalf("execution traces wrong: %+v", execs)
	}
}

func TestJSONWorkflow(t *testing.T) {
	app := New()
	_, err := app.LoadWorkflowJSON([]byte(`{
	  "name":"discount",
	  "triggers":[{"type":"http.route","method":"POST","path":"/discount"}],
	  "nodes":[
	    {"name":"Check","type":"logic.if","config":{"condition":"{{ $json.amount >= 1000 }}"}},
	    {"name":"Big","type":"http.respond","config":{"status":200,"body":{"discount":"10%"}}},
	    {"name":"Small","type":"http.respond","config":{"status":200,"body":{"discount":"0%"}}}
	  ],
	  "edges":[
	    {"from":"Check","port":"true","to":"Big"},
	    {"from":"Check","port":"false","to":"Small"}
	  ]}`))
	if err != nil {
		t.Fatal(err)
	}
	base := startTestApp(t, app)
	if code, body, _ := doReq(t, "POST", base+"/discount", `{"amount":2000}`, nil); code != 200 || !strings.Contains(body, "10%") {
		t.Fatalf("json workflow true branch: %d %s", code, body)
	}
	if code, body, _ := doReq(t, "POST", base+"/discount", `{"amount":5}`, nil); code != 200 || !strings.Contains(body, "0%") {
		t.Fatalf("json workflow false branch: %d %s", code, body)
	}
	// Cycle must be rejected.
	_, err = app.LoadWorkflowJSON([]byte(`{"name":"bad","nodes":[
	  {"name":"A","type":"util.noop"},{"name":"B","type":"util.noop"}],
	  "edges":[{"from":"A","to":"B"},{"from":"B","to":"A"}]}`))
	if err == nil {
		t.Fatal("cyclic workflow must be rejected")
	}
}

func TestExpression(t *testing.T) {
	app := New()
	c := newCtx(app)
	c.body = []byte(`{"total": 150, "items": [1,2,3], "user": {"age": 20}}`)
	c.headers["x-plan"] = []string{"pro"}
	cases := map[string]bool{
		"{{ $json.total > 100 }}":                         true,
		"{{ $json.total > 100 && $json.user.age >= 18 }}": true,
		"{{ len($json.items) == 3 }}":                     true,
		`{{ $headers.x-plan == "pro" }}`:                  true,
		"{{ $json.total < 100 || $json.total == 150 }}":   true,
		"{{ !($json.total == 150) }}":                     false,
	}
	for expr, want := range cases {
		got, err := EvalCondition(c, expr)
		if err != nil || got != want {
			t.Fatalf("%s => %v, %v; want %v", expr, got, err, want)
		}
	}
}

func TestSSE(t *testing.T) {
	app := New()
	app.SSE("/events", func(c Ctx) error {
		_ = c.SSEvent("tick", Map{"i": 1})
		return c.SSEvent("tick", "hello")
	})
	base := startTestApp(t, app)
	code, body, hdr := doReq(t, "GET", base+"/events", "", nil)
	if code != 200 || !strings.Contains(hdr.Get("Content-Type"), "text/event-stream") ||
		!strings.Contains(body, "event: tick") || !strings.Contains(body, "hello") {
		t.Fatalf("sse: %d %v %q", code, hdr, body)
	}
}

func TestWebSocketEcho(t *testing.T) {
	app := New()
	app.WS("/ws", func(c Ctx) error {
		ws, err := c.WebSocket()
		if err != nil {
			return err
		}
		for {
			typ, msg, err := ws.ReadMessage()
			if err != nil {
				return nil
			}
			if err := ws.WriteMessage(typ, append([]byte("echo: "), msg...)); err != nil {
				return nil
			}
		}
	})
	base := startTestApp(t, app)
	addr := strings.TrimPrefix(base, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", addr, key)
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("ws handshake status: %s", status)
	}
	// consume headers, verify accept key
	h := sha1.New()
	io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	wantAccept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	found := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(line, wantAccept) {
			found = true
		}
		if line == "\r\n" {
			break
		}
	}
	if !found {
		t.Fatal("bad Sec-WebSocket-Accept")
	}
	// send masked text frame "hi"
	payload := []byte("hi")
	mask := [4]byte{1, 2, 3, 4}
	frame := []byte{0x81, 0x80 | byte(len(payload))}
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	// read echo frame
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		t.Fatal(err)
	}
	length := int(hdr[1] & 0x7f)
	data := make([]byte, length)
	if _, err := io.ReadFull(br, data); err != nil {
		t.Fatal(err)
	}
	if string(data) != "echo: hi" {
		t.Fatalf("ws echo = %q", data)
	}
	_ = binary.BigEndian
}

func TestPageRenderAndStatic(t *testing.T) {
	app := New()
	dir := t.TempDir()
	// template via file
	if err := writeFile(dir+"/home.html", `{{define "home"}}<h1>{{.Title}}</h1>{{end}}`); err != nil {
		t.Fatal(err)
	}
	if err := app.Templates(dir + "/*.html"); err != nil {
		t.Fatal(err)
	}
	app.Page("/", "home", func(c Ctx) (any, error) { return Map{"Title": "Hi <b>"}, nil })
	if err := writeFile(dir+"/hello.txt", "static hello"); err != nil {
		t.Fatal(err)
	}
	app.Static("/static", dir)
	base := startTestApp(t, app)
	code, body, _ := doReq(t, "GET", base+"/", "", nil)
	if code != 200 || !strings.Contains(body, "Hi &lt;b&gt;") {
		t.Fatalf("page render + escaping: %d %q", code, body)
	}
	code, body, hdr := doReq(t, "GET", base+"/static/hello.txt", "", nil)
	if code != 200 || body != "static hello" || hdr.Get("ETag") == "" {
		t.Fatalf("static: %d %q etag=%q", code, body, hdr.Get("ETag"))
	}
	if code, _, _ := doReq(t, "GET", base+"/static/../vayu.go", "", nil); code == 200 {
		t.Fatal("path traversal must not serve files")
	}
}

func writeFile(path, content string) error {
	return writeFileOS(path, content)
}

func TestMiddlewareAndAdmin(t *testing.T) {
	app := New()
	app.Use(Recover(), CORS(), RequestID())
	app.Get("/panic", func(c Ctx) error { panic("boom") })
	app.Route("GET", "/private").Use(AuthBearer("tok")).Then(func(c Ctx) error {
		return c.SendString("secret")
	})
	app.MountAdmin("/admin")
	app.MountOpenAPI("/openapi.json", "Test", "1")
	base := startTestApp(t, app)
	if code, _, _ := doReq(t, "GET", base+"/panic", "", nil); code != 500 {
		t.Fatalf("recover: %d", code)
	}
	if code, _, _ := doReq(t, "GET", base+"/private", "", nil); code != 401 {
		t.Fatalf("auth: %d", code)
	}
	if code, body, _ := doReq(t, "GET", base+"/private", "", map[string]string{"Authorization": "Bearer tok"}); code != 200 || body != "secret" {
		t.Fatalf("auth ok: %d %q", code, body)
	}
	if code, body, _ := doReq(t, "GET", base+"/admin/methods", "", nil); code != 200 || !strings.Contains(body, "QUERY") {
		t.Fatalf("admin methods: %d %s", code, body)
	}
	if code, body, _ := doReq(t, "GET", base+"/openapi.json", "", nil); code != 200 || !strings.Contains(body, "openapi") {
		t.Fatalf("openapi: %d %s", code, body)
	}
}

func TestTCPUDP(t *testing.T) {
	app := New()
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if err := app.StartTCP("127.0.0.1:0", func(conn *TCPConn) error {
		line, err := conn.ReadLine()
		if err != nil {
			return err
		}
		return conn.WriteLine("echo: " + line)
	}); err != nil {
		t.Fatal(err)
	}
	// find TCP addr from listeners
	app.mu.Lock()
	tcpAddr := app.listeners[len(app.listeners)-1].Addr().String()
	app.mu.Unlock()
	conn, err := net.Dial("tcp", tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintln(conn, "ping")
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "echo: ping" {
		t.Fatalf("tcp echo: %q %v", line, err)
	}
	if err := app.StartUDP("127.0.0.1:0", func(c *net.UDPConn, addr *net.UDPAddr, data []byte) {
		_, _ = c.WriteToUDP(append([]byte("echo: "), data...), addr)
	}); err != nil {
		t.Fatal(err)
	}
	_ = startTestApp(t, app) // also exercises HTTP + shutdown cleanup
}

func BenchmarkRouterStatic(b *testing.B) {
	app := New()
	app.Get("/users/list", func(c Ctx) error { return c.SendString("ok") })
	app.Get("/users/:id<int>", func(c Ctx) error { return c.SendString("ok") })
	c := newCtx(app)
	c.method, c.path = "GET", "/users/list"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.respBody = nil
		app.dispatch(c)
	}
}

func BenchmarkRouterParam(b *testing.B) {
	app := New()
	app.Get("/users/:id<int>/posts/:slug", func(c Ctx) error { return c.SendString("ok") })
	c := newCtx(app)
	c.method, c.path = "GET", "/users/42/posts/hello-world"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.respBody = nil
		app.dispatch(c)
	}
}

func TestHTTP2OverTLS(t *testing.T) {
	cert := selfSignedCert(t)
	app := New()
	app.Get("/h2", func(c Ctx) error {
		cc := c.(*ctx)
		return c.JSON(Map{"protocol": cc.protocol})
	})
	if err := app.StartTLSConfig("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
	}()
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // test only
		ForceAttemptHTTP2: true,
	}}
	resp, err := client.Get("https://" + app.Addr() + "/h2")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 || !strings.Contains(string(body), "http2") {
		t.Fatalf("expected HTTP/2, got %s %s", resp.Proto, body)
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
