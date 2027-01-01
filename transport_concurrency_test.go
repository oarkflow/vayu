package vayu

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// High-concurrency transport benches (W2, v7.3.4): the Mac c200 shape
// where Fiber led Vayu 2-4% while c10/c50 led. SetParallelism(50) on a
// 4-CPU VM ~= 200 goroutines contending, matching c200's goroutine
// count (not its CPU count); numbers are for before/after comparison
// on one machine, not absolute claims.

func benchApp() *App {
	app := New(Config{Cells: -1})
	app.Get("/text", func(c Ctx) error { return c.SendString("hello") })
	app.Get("/json", func(c Ctx) error { return c.JSON(Map{"hello": "world"}) })
	app.Get("/users/:id", func(c Ctx) error {
		return c.JSON(Map{"id": c.Params("id")})
	})
	app.Post("/echo", func(c Ctx) error { return c.SendBytes(c.Body()) })
	return app
}

// BenchmarkDispatchParallel isolates dispatch() contention
// (in-flight counter, router memo generation, cached date is not in
// dispatch) from transport I/O.
func BenchmarkDispatchParallel(b *testing.B) {
	app := benchApp()
	for _, tc := range []struct{ name, method, path string }{
		{"text", "GET", "/text"},
		{"json", "GET", "/json"},
		{"param", "GET", "/users/42"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetParallelism(50)
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					c := getCtx(app)
					c.method = tc.method
					c.path = tc.path
					app.dispatch(c)
					putCtx(c)
				}
			})
		})
	}
}

// repeatReader serves the same request bytes forever, like a
// keep-alive connection receiving identical requests.
type repeatReader struct {
	data []byte
	pos  int
}

func (r *repeatReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		m := copy(p[n:], r.data[r.pos:])
		n += m
		r.pos += m
		if r.pos == len(r.data) {
			r.pos = 0
		}
	}
	return n, nil
}

// BenchmarkServeCycleParallel replicates the goroutine-engine
// keep-alive loop body (serveHTTP1) per goroutine with its own
// br/bw/arena, writing to io.Discard: transport CPU only, no socket
// syscalls. It must be kept in step with serveHTTP1.
func BenchmarkServeCycleParallel(b *testing.B) {
	app := benchApp()
	for _, tc := range []struct{ name, raw string }{
		{"text", "GET /text HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\nAccept: text/plain\r\n\r\n"},
		{"json", "GET /json HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\nAccept: application/json\r\n\r\n"},
		{"param", "GET /users/42 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\nAccept: application/json\r\n\r\n"},
		{"echo", "POST /echo HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetParallelism(50)
			raw := []byte(tc.raw)
			b.RunParallel(func(pb *testing.PB) {
				br := bufio.NewReaderSize(&repeatReader{data: raw}, 8192)
				bw := bufio.NewWriterSize(io.Discard, 8192)
				var arena []byte
				var respBuf []byte
				var reuse *ctx
				for pb.Next() {
					if app.isClosing() {
						b.Fatal("closing")
					}
					c, keepAlive, err := app.readRequestArenaReuse(nil, br, &arena, reuse)
					if err != nil {
						b.Fatalf("read: %v", err)
					}
					c.bufReader = br
					c.flushBW = bw
					app.dispatch(c)
					keepAlive = keepAlive && !c.wantsClose()
					keepAlive = keepAlive && !app.isClosing()
					if err := app.writeResponseBuf(io.Discard, c, keepAlive, &respBuf); err != nil {
						b.Fatalf("write: %v", err)
					}
					reuse = resetCtxForReuse(c)
					_ = bw
				}
			})
		})
	}
}

// BenchmarkServeCycleSerial is the single-goroutine counterpart:
// dispatch ns/op and allocs must not regress there either.
func BenchmarkServeCycleSerial(b *testing.B) {
	app := benchApp()
	raw := []byte("GET /text HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\nAccept: text/plain\r\n\r\n")
	br := bufio.NewReaderSize(&repeatReader{data: raw}, 8192)
	bw := bufio.NewWriterSize(io.Discard, 8192)
	var arena []byte
	var respBuf []byte
	var reuse *ctx
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c, keepAlive, err := app.readRequestArenaReuse(nil, br, &arena, reuse)
		if err != nil {
			b.Fatalf("read: %v", err)
		}
		c.bufReader = br
		c.flushBW = bw
		app.dispatch(c)
		if err := app.writeResponseBuf(io.Discard, c, keepAlive, &respBuf); err != nil {
			b.Fatalf("write: %v", err)
		}
		reuse = resetCtxForReuse(c)
	}
}

// ---- W2 correctness tests ----

func TestInFlightExactUnderConcurrency(t *testing.T) {
	for _, shards := range []int{0, 1, 3, 32, 1000} {
		app := New(Config{Cells: -1, InFlightShards: shards})
		entered := make(chan struct{}, 64)
		release := make(chan struct{})
		app.Get("/block", func(c Ctx) error {
			entered <- struct{}{}
			<-release
			return c.SendString("ok")
		})
		const n = 48
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := getCtx(app)
				c.method, c.path = "GET", "/block"
				app.dispatch(c)
				putCtx(c)
			}()
		}
		for i := 0; i < n; i++ {
			<-entered
		}
		if got := app.InFlight(); got != n {
			t.Fatalf("shards=%d InFlight=%d want %d", shards, got, n)
		}
		close(release)
		wg.Wait()
		if got := app.InFlight(); got != 0 {
			t.Fatalf("shards=%d InFlight after drain=%d want 0", shards, got)
		}
	}
}

func TestMaxInFlightExactUnderConcurrency(t *testing.T) {
	app := New(Config{Cells: -1, MaxInFlight: 8})
	entered := make(chan struct{}, 64)
	release := make(chan struct{})
	app.Get("/block", func(c Ctx) error {
		entered <- struct{}{}
		<-release
		return c.SendString("ok")
	})
	const n = 64
	statuses := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := getCtx(app)
			c.method, c.path = "GET", "/block"
			app.dispatch(c)
			statuses <- c.status
			putCtx(c)
		}()
	}
	// 8 admitted (blocked in handler), 56 rejected with 503.
	rejected := 0
	deadline := time.Now().Add(10 * time.Second)
	for rejected < n-8 && time.Now().Before(deadline) {
		select {
		case st := <-statuses:
			if st != 503 {
				t.Fatalf("status %d want 503 for rejected", st)
			}
			rejected++
		case <-time.After(10 * time.Millisecond):
		}
	}
	if rejected != n-8 {
		t.Fatalf("rejected=%d want %d", rejected, n-8)
	}
	for i := 0; i < 8; i++ { // admitted handlers all enter; a 9th never does
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d admitted handlers entered, want 8", i)
		}
	}
	select {
	case <-entered:
		t.Fatal("9th request admitted past MaxInFlight")
	case <-time.After(50 * time.Millisecond):
	}
	if got := app.InFlight(); got != 8 {
		t.Fatalf("InFlight=%d want 8", got)
	}
	close(release)
	wg.Wait()
	if got := app.InFlight(); got != 0 {
		t.Fatalf("InFlight after=%d want 0", got)
	}
}

func TestStreamingGateInvalidation(t *testing.T) {
	app := New(Config{Cells: -1})
	app.Post("/echo", func(c Ctx) error { return c.SendBytes(c.Body()) })
	if app.streamingRoutes.Load() || app.promotionRoutes.Load() {
		t.Fatal("flags set before any streaming/blocking route")
	}
	parse := func(raw string) *ctx {
		br := bufio.NewReader(strings.NewReader(raw))
		var arena []byte
		c, _, err := app.readRequestArena(nil, br, &arena)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return c
	}
	// Buffered before any streaming route exists.
	c := parse("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
	if string(c.body) != "hello" || c.bodyReader != nil {
		t.Fatalf("buffered: body=%q reader=%v", c.body, c.bodyReader)
	}
	putCtx(c)
	if app.routeNeedsPromotion(&ctx{method: "GET", path: "/echo"}) {
		t.Fatal("promotion before blocking/streaming route")
	}
	// Late registration flips the gates.
	app.Post("/up", func(c Ctx) error { return nil }).Streaming()
	if !app.streamingRoutes.Load() || !app.promotionRoutes.Load() {
		t.Fatal("flags not set after .Streaming()")
	}
	c = parse("POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
	if c.bodyReader == nil {
		t.Fatal("streaming route body not streamed after gate flip")
	}
	got, err := io.ReadAll(c.bodyReader)
	if err != nil || string(got) != "hello" {
		t.Fatalf("streamed body %q err %v", got, err)
	}
	putCtx(c)
	// Non-streaming route stays buffered with the gate on.
	c = parse("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
	if string(c.body) != "hello" {
		t.Fatalf("echo after gate: body=%q", c.body)
	}
	putCtx(c)
	if !app.routeNeedsPromotion(&ctx{method: "POST", path: "/up"}) {
		t.Fatal("streaming route not promoted")
	}
	if app.routeNeedsPromotion(&ctx{method: "POST", path: "/echo"}) {
		t.Fatal("plain route promoted")
	}
	// Blocking alone flips promotion but not streaming.
	app2 := New(Config{Cells: -1})
	app2.Get("/slow", func(c Ctx) error { return nil }).Blocking()
	if app2.streamingRoutes.Load() || !app2.promotionRoutes.Load() {
		t.Fatal("blocking flags wrong")
	}
	if !app2.routeNeedsPromotion(&ctx{method: "GET", path: "/slow"}) {
		t.Fatal("blocking route not promoted")
	}
}

type recordConn struct {
	stubConn
	wrote bytes.Buffer
}

func (r *recordConn) Write(b []byte) (int, error) { return r.wrote.Write(b) }

func TestFlushTargets(t *testing.T) {
	app := New(Config{Cells: -1})
	// No target: error, not panic (SSE/stream on unsupported transport).
	c := newCtx(app)
	c.protocol = "http1"
	if c.hasFlush() {
		t.Fatal("hasFlush with no target")
	}
	if err := c.flush([]byte("x")); err == nil {
		t.Fatal("flush with no target: nil error")
	}
	// flushBW: write + flush, chunked framing via WriteStream.
	var sink bytes.Buffer
	c.flushBW = bufio.NewWriter(&sink)
	if !c.hasFlush() {
		t.Fatal("hasFlush flushBW")
	}
	if err := c.WriteStream([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := c.EndStream(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sink.String(), "Transfer-Encoding: chunked") ||
		!strings.Contains(sink.String(), "2\r\nhi\r\n") ||
		!strings.HasSuffix(sink.String(), "0\r\n\r\n") {
		t.Fatalf("chunked via flushBW: %q", sink.String())
	}
	// flushConn: direct write.
	rc := &recordConn{}
	c2 := newCtx(app)
	c2.flushConn = rc
	if err := c2.flush([]byte("abc")); err != nil || rc.wrote.String() != "abc" {
		t.Fatalf("flushConn: %q %v", rc.wrote.String(), err)
	}
	// flushFn still honored for custom transports.
	c3 := newCtx(app)
	var got string
	c3.flushFn = func(b []byte) error { got = string(b); return nil }
	if err := c3.flush([]byte("zz")); err != nil || got != "zz" {
		t.Fatalf("flushFn: %q %v", got, err)
	}
	// Reset clears every flush target (conn-local reuse safety).
	if resetCtxForReuse(c2) != c2 || c2.hasFlush() {
		t.Fatal("resetCtx did not clear flush target")
	}
}

func TestExpectContinueAndFoldHeaders(t *testing.T) {
	app := New(Config{Cells: -1})
	app.Post("/echo", func(c Ctx) error { return c.SendBytes(c.Body()) })
	rc := &recordConn{}
	raw := "POST /echo HTTP/1.1\r\nHost: x\r\nExpect: 100-Continue\r\nConnection: Keep-Alive\r\nContent-Length: 5\r\n\r\nhello"
	br := bufio.NewReader(strings.NewReader(raw))
	var arena []byte
	c, keepAlive, err := app.readRequestArena(rc, br, &arena)
	if err != nil {
		t.Fatal(err)
	}
	if rc.wrote.String() != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("interim response %q", rc.wrote.String())
	}
	if !keepAlive || string(c.body) != "hello" {
		t.Fatalf("keepAlive=%v body=%q", keepAlive, c.body)
	}
	putCtx(c)
	// Chunked + Connection: close, mixed case.
	raw = "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: Chunked\r\nConnection: Close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
	br = bufio.NewReader(strings.NewReader(raw))
	c, keepAlive, err = app.readRequestArena(nil, br, &arena)
	if err != nil {
		t.Fatal(err)
	}
	if keepAlive || string(c.body) != "hello" {
		t.Fatalf("chunked keepAlive=%v body=%q", keepAlive, c.body)
	}
	putCtx(c)
}

func TestContainsFold(t *testing.T) {
	for _, tc := range []struct {
		s, sub string
		want   bool
	}{
		{"chunked", "chunked", true},
		{"Chunked", "chunked", true},
		{"gzip, CHUNKED", "chunked", true},
		{"close", "keep-alive", false},
		{"Keep-Alive", "keep-alive", true},
		{"", "close", false},
		{"clos", "close", false},
		{"Keep-alive", "keep-alive", true}, // Kelvin sign lowers to k: fallback path
	} {
		if got := containsFold(tc.s, tc.sub); got != tc.want {
			t.Errorf("containsFold(%q,%q)=%v want %v", tc.s, tc.sub, got, tc.want)
		}
	}
}

func TestWriteResponseBufReuse(t *testing.T) {
	app := New(Config{Cells: -1})
	var buf []byte
	c := newCtx(app)
	c.bodyStr = "hello"
	var sink bytes.Buffer
	if err := app.writeResponseBuf(&sink, c, true, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sink.String(), "Content-Length: 5\r\n\r\nhello") {
		t.Fatalf("fast path: %q", sink.String())
	}
	if buf == nil {
		t.Fatal("buf not retained for reuse")
	}
	// Slow path (status + header) reuses the same buffer.
	c2 := newCtx(app)
	c2.status = 201
	c2.Set("X-Test", "1")
	c2.bodyStr = "hi"
	sink.Reset()
	if err := app.writeResponseBuf(&sink, c2, false, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sink.String(), "201") || !strings.Contains(sink.String(), "Connection: close") {
		t.Fatalf("slow path: %q", sink.String())
	}
	// Oversized response drops the buffer instead of pinning it.
	c3 := newCtx(app)
	c3.respBody = make([]byte, 128<<10)
	sink.Reset()
	if err := app.writeResponseBuf(&sink, c3, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf != nil {
		t.Fatalf("oversized buf retained cap=%d", cap(buf))
	}
}

// TestServeHTTP1KeepAliveNoLeak exercises the real goroutine engine:
// conn-local ctx/respBuf reuse must not leak headers or response
// state between requests on one connection.
func TestServeHTTP1KeepAliveNoLeak(t *testing.T) {
	app := New(Config{Cells: -1, Reactor: "goroutine"})
	app.Get("/x", func(c Ctx) error {
		if v := c.Get("X-Test"); v != "" {
			c.Set("X-Echo", v)
		}
		return c.SendString("ok")
	})
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown(context.Background())
	conn, err := net.Dial("tcp", app.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	roundTrip := func(req string) string {
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatal(err)
		}
		var sb strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read head: %v (%q)", err, sb.String())
			}
			sb.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		body := make([]byte, 2)
		if _, err := io.ReadFull(br, body); err != nil {
			t.Fatal(err)
		}
		return sb.String() + string(body)
	}
	r1 := roundTrip("GET /x HTTP/1.1\r\nHost: x\r\nX-Test: one\r\n\r\n")
	if !strings.Contains(r1, "X-Echo: one") || !strings.HasSuffix(r1, "ok") {
		t.Fatalf("first response %q", r1)
	}
	r2 := roundTrip("GET /x HTTP/1.1\r\nHost: x\r\n\r\n")
	if strings.Contains(r2, "X-Echo") || !strings.HasSuffix(r2, "ok") {
		t.Fatalf("second response leaked state: %q", r2)
	}
	r3 := roundTrip("GET /x HTTP/1.1\r\nHost: x\r\nX-Test: three\r\nConnection: close\r\n\r\n")
	if !strings.Contains(r3, "X-Echo: three") {
		t.Fatalf("third response %q", r3)
	}
	if got := app.InFlight(); got != 0 {
		t.Fatalf("InFlight=%d want 0", got)
	}
}

func TestIsClosingMirror(t *testing.T) {
	app := New(Config{Cells: -1, Reactor: "goroutine"})
	app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	if app.isClosing() {
		t.Fatal("closing before shutdown")
	}
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if err := app.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !app.isClosing() || !app.IsShuttingDown() {
		t.Fatal("not closing after shutdown")
	}
	app.resetForReload()
	if app.isClosing() {
		t.Fatal("closing after resetForReload")
	}
}
