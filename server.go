package vayu

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Listen starts the HTTP server (blocking). TCP serves HTTP/1.1 (+WS/SSE);
// with ListenTLS, ALPN negotiates HTTP/2 (stdlib) or HTTP/1.1 (fast path).
func (a *App) Listen(addr string) error {
	if err := a.checkProtocols(); err != nil {
		return err
	}
	// .env: load initially
	if a.cfg.EnvFile != "" {
		if err := a.LoadEnvFile(a.cfg.EnvFile); err != nil {
			a.Logger().Warn("env: initial load failed", Map{"error": err.Error()})
		}
		if v := a.Env("VAYU_ADDR"); v != "" && addr == "" {
			addr = v
		}
		if a.cfg.EnvReload {
			stop := a.watchEnv(a.cfg.EnvFile, time.Second)
			defer stop()
		}
	}
	for {
		if err := a.Start(addr); err != nil {
			return err
		}
		a.fireStartup()
		for _, fn := range a.hooks.OnListen {
			fn(a, a.Addr())
		}
		for _, fn := range a.hooks.OnReady {
			fn(a)
		}
		a.printBanner(a.Addr())
		a.waitShutdown()
		a.mu.Lock()
		reload := a.reloadRequested
		a.mu.Unlock()
		if !reload {
			return nil
		}
		// Entire application reload on .env change
		_ = a.Shutdown(context.Background())
		if err := a.LoadEnvFile(a.cfg.EnvFile); err != nil {
			a.Logger().Error("env: reload failed, restarting with previous config", Map{"error": err.Error()})
		}
		for _, fn := range a.hooks.OnConfigReload {
			fn(a)
		}
		a.resetForReload()
		a.Logger().Info("env: application reloaded", Map{"addr": addr})
	}
}

// waitShutdown blocks until Shutdown or SIGINT/SIGTERM (graceful).
func (a *App) waitShutdown() {
	if a.cfg.DisableSignals {
		<-a.done
		return
	}
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	if upgradeSignal != nil {
		signal.Notify(sig, upgradeSignal)
	}
	defer signal.Stop(sig)
	for {
		select {
		case <-a.done:
			return
		case s := <-sig:
			if upgradeSignal != nil && s == upgradeSignal {
				// Zero-downtime upgrade: start the new process, and only
				// once it is accepting drain this one. On failure keep serving.
				if err := a.Upgrade(); err != nil {
					a.Logger().Error("upgrade failed; continuing to serve", Map{"error": err.Error()})
					continue
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownGrace)
			_ = a.Shutdown(ctx)
			cancel()
			return
		}
	}
}

// ListenTLS starts the HTTPS server (blocking).
func (a *App) ListenTLS(addr, certFile, keyFile string) error {
	if err := a.checkProtocols(); err != nil {
		return err
	}
	if err := a.StartTLS(addr, certFile, keyFile); err != nil {
		return err
	}
	a.fireStartup()
	for _, fn := range a.hooks.OnListen {
		fn(a, a.Addr())
	}
	for _, fn := range a.hooks.OnReady {
		fn(a)
	}
	a.printBanner(a.Addr())
	a.waitShutdown()
	return nil
}

func (a *App) checkProtocols() error {
	if a.cfg.Protocols&HTTP3 != 0 {
		return errors.New("vayu: HTTP/3 runs on UDP: call StartHTTP3TLS/ListenHTTP3 (in addition to Listen for TCP)")
	}
	return nil
}

// Start starts listening without blocking (tests, embedding).
func (a *App) Start(addr string) error {
	if err := a.checkPlainHTTP(); err != nil {
		return err
	}
	if err := a.startup(); err != nil {
		return err
	}
	// Extensible transport selection with fallback chain.
	name := a.cfg.Transport
	if name == "" {
		name = a.cfg.Reactor
	}
	if a.cfg.StreamRequestBody || a.hasStreamingRoutes() || a.cfg.MaxConnsPerIP > 0 || a.cfg.ReadHeaderTimeout > 0 || a.cfg.MinBodyRate > 0 || a.cfg.RequestHeadHandler != nil {
		name = "goroutine" // per-conn limits/deadlines/head-gate need goroutine engine
	}
	if name != "" && name != "goroutine" {
		if t, ok := lookupTransport(name); ok {
			if err := t.Serve(a, addr); err == nil {
				return nil
			}
			// fall through to goroutine engine
		}
	}
	t, _ := lookupTransport("goroutine")
	return t.Serve(a, addr)
}

// StartTLS starts a TLS listener without blocking.
func (a *App) StartTLS(addr, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	// Kavach secure default: TLS 1.3 only, CurvePreferences left nil
	// (PQ hybrid inherited). TLS 1.2 is available only on the
	// explicitly named LegacyTLSListener (transport_profile.go).
	return a.StartTLSConfig(addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
}

// StartTLSConfig starts a TLS listener with a custom config (SNI, mTLS...).
func (a *App) StartTLSConfig(addr string, tc *tls.Config) error {
	if err := a.startup(); err != nil {
		return err
	}
	// Never serve below TLS 1.2, whatever the caller's config says (a zero
	// MinVersion would otherwise fall back to the library default).
	tc = tc.Clone()
	if tc.MinVersion < tls.VersionTLS12 {
		tc.MinVersion = tls.VersionTLS12
	}
	if len(tc.NextProtos) == 0 {
		tc.NextProtos = []string{"h2", "http/1.1"}
	}
	raw, err := a.listenTCP(addr)
	if err != nil {
		return err
	}
	ln := tls.NewListener(raw, tc)
	a.registerListener(ln)
	a.startAcceptors(ln, tc)
	signalUpgradeReady()
	return nil
}

func (a *App) registerListener(ln net.Listener) {
	a.mu.Lock()
	a.listeners = append(a.listeners, ln)
	a.addr = ln.Addr().String()
	a.mu.Unlock()
	// Start raw TCP/UDP services declared via app.TCP/app.UDP.
	a.startRawServices()
}

// startAcceptors runs cfg.Acceptors accept loops on ln (default 1).
// Multiple acceptors drain a deep backlog faster after connection
// bursts (e.g. 500 simultaneous dials against a 128-deep darwin
// somaxconn queue); Go's netpoller wakes one waiter per readiness
// event, so this does not thundering-herd.
func (a *App) startAcceptors(ln net.Listener, tc *tls.Config) {
	n := a.cfg.Acceptors
	if n <= 0 {
		n = 1
	}
	if n > 64 {
		n = 64
	}
	for i := 0; i < n; i++ {
		go a.acceptLoop(ln, tc)
	}
}

func (a *App) acceptLoop(ln net.Listener, tc *tls.Config) {
	backoff := time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if a.isClosing() {
				return
			}
			// Temporary accept errors (EMFILE/ENFILE under fd
			// pressure, ECONNABORTED from a reset queued conn)
			// must not spin or kill the loop: bounded backoff.
			time.Sleep(backoff)
			if backoff < 100*time.Millisecond {
				backoff *= 2
			}
			continue
		}
		backoff = time.Millisecond
		if !a.admitConn(conn) {
			// Shed load: 503 + close rather than queue unboundedly.
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 1\r\n\r\n"))
			conn.Close()
			continue
		}
		a.conns.Add(1)
		for _, fn := range a.hooks.OnConnection {
			fn(conn)
		}
		go func() {
			defer a.conns.Done()
			defer a.forgetConn(conn)
			a.serveConn(conn, tc != nil)
		}()
	}
}

func (a *App) serveConn(conn net.Conn, isTLS bool) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if isTLS {
		tlsConn, ok := conn.(*tls.Conn)
		if ok {
			hs := a.cfg.ReadTimeout
			if a.cfg.TLSHandshakeTimeout > 0 {
				hs = a.cfg.TLSHandshakeTimeout
			} else if a.cfg.ReadHeaderTimeout > 0 && (hs <= 0 || a.cfg.ReadHeaderTimeout < hs) {
				hs = a.cfg.ReadHeaderTimeout // a stalled handshake is as costly as stalled headers
			}
			_ = conn.SetDeadline(time.Now().Add(hs))
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			_ = conn.SetDeadline(time.Time{})
			if tlsConn.ConnectionState().NegotiatedProtocol == "h2" &&
				a.cfg.Protocols&HTTP2 != 0 {
				a.serveHTTP2Custom(conn)
				return
			}
		}
	}
	a.serveHTTP1(conn)
}

// ---- HTTP/1.1 fast path ----

func (a *App) serveHTTP1(conn net.Conn) {
	// expect starts true: the h2c Peek below performs the first request's first read.
	hr := &headReader{conn: conn, hdr: a.cfg.ReadHeaderTimeout, expect: true}
	var src io.Reader = conn
	if hr.hdr > 0 {
		src = hr // only pay for the wrapper when a header budget is configured
	}
	br := bufio.NewReaderSize(src, 8192)
	var arena []byte // per-connection head arena, reused by every request on this conn
	// h2c prior-knowledge detection
	if peek, err := br.Peek(3); err == nil && string(peek) == "PRI" && a.cfg.Protocols&HTTP2 != 0 {
		a.serveHTTP2Custom(&peekConn{Conn: conn, r: br})
		return
	}
	bw := bufio.NewWriterSize(conn, 8192)
	var respBuf []byte // per-connection response buffer (no pool churn)
	var reuse *ctx     // per-connection ctx (no pool churn, memo stays)
	var deadlineSet time.Time
	for first := true; ; first = false {
		// While draining, a connection that was accepted just before the
		// listener closed still gets its first request served (with
		// Connection: close); only idle keep-alive connections are dropped.
		if a.isClosing() && !first {
			return
		}
		// Refresh deadlines coarsely (syscall per request is costly);
		// 5s granularity is fine for idle/write timeouts.
		if !hr.armed && time.Since(deadlineSet) > 5*time.Second {
			_ = conn.SetReadDeadline(time.Now().Add(a.cfg.IdleTimeout))
			_ = conn.SetWriteDeadline(time.Now().Add(a.cfg.WriteTimeout + a.cfg.IdleTimeout))
			deadlineSet = time.Now()
		}
		// The head budget is armed by headReader on the first read of a
		// request (see there); nothing extra runs on the hot path.
		if !first {
			hr.expect, hr.started = true, false
		}
		c, keepAlive, err := a.readRequestArenaReuse(conn, br, &arena, reuse)
		reuse = nil
		hr.expect = false
		if err != nil {
			var ne net.Error
			switch {
			case errors.Is(err, errIdleTimeout):
				return // idle keep-alive connection timed out: close quietly
			case errors.As(err, &ne) && ne.Timeout():
				a.CountEvent("h1_read_timeouts", 1)
				_, _ = bw.WriteString("HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				_ = bw.Flush()
			case err != io.EOF && !errors.Is(err, net.ErrClosed):
				writeSimpleError(bw, err)
			}
			return
		}
		if hr.armed {
			// Head received; the body keeps the pre-existing read budget.
			_ = conn.SetReadDeadline(time.Now().Add(a.cfg.IdleTimeout))
			hr.armed = false
			deadlineSet = time.Now()
		}
		c.bufReader = br
		c.flushBW = bw
		a.dispatch(c)
		if c.streaming || c.ws != nil {
			// SSE/WS handlers already wrote to the wire.
			return
		}
		keepAlive = keepAlive && !c.wantsClose()
		keepAlive = keepAlive && !a.isClosing()
		// Steady state is one read + one write syscall: the
		// response is already assembled in respBuf, so write it
		// straight to the conn instead of copying through bw and
		// flushing. bw is empty here unless a streaming write
		// buffered without flushing (flush() always flushes);
		// keep wire order by falling back to bw then.
		var w io.Writer = bw
		if bw.Buffered() == 0 {
			w = conn
		}
		if err := a.writeResponseBuf(w, c, keepAlive, &respBuf); err != nil {
			return
		}
		if w == io.Writer(bw) {
			if err := bw.Flush(); err != nil {
				return
			}
		}
		reuse = resetCtxForReuse(c)
		if !keepAlive {
			return
		}
	}
}

func writeSimpleError(bw *bufio.Writer, err error) {
	status := 400
	var he *HTTPError
	if errors.As(err, &he) {
		status = he.Status
	}
	fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		status, statusText(status))
	_ = bw.Flush()
}

func (a *App) readRequest(conn net.Conn, br *bufio.Reader) (*ctx, bool, error) {
	var arena []byte
	return a.readRequestArena(conn, br, &arena)
}

// readRequestArena parses one request. *arenaBuf is a per-connection scratch
// buffer reused across requests so the hot path does not allocate for the
// head; it is only rewritten when the next request on the connection starts,
// i.e. after the previous request (and its ctx) is finished.
func (a *App) readRequestArena(conn net.Conn, br *bufio.Reader, arenaBuf *[]byte) (*ctx, bool, error) {
	return a.readRequestArenaReuse(conn, br, arenaBuf, nil)
}

// readRequestArenaReuse is readRequestArena with a connection-local
// ctx to reuse (nil = pool). On error the ctx is dropped, as before:
// the connection is closing anyway.
func (a *App) readRequestArenaReuse(conn net.Conn, br *bufio.Reader, arenaBuf *[]byte, reuse *ctx) (*ctx, bool, error) {
	// Request line.
	// bufio's ReadSlice results are only valid until the next read, and a
	// later fill slides the buffer over earlier lines. Every head line is
	// therefore copied into a per-request arena that is never rewritten, so
	// the strings derived from it (path, params, header values) stay valid
	// for the life of the request regardless of TCP segmentation.
	if cap(*arenaBuf) == 0 {
		*arenaBuf = make([]byte, 0, 2048)
	}
	arena := (*arenaBuf)[:0]
	keep := func(b []byte) []byte {
		if cap(arena)-len(arena) < len(b) {
			n := 2 * len(b)
			if n < 1024 {
				n = 1024
			}
			// Never reallocate in place: earlier lines still alias the old
			// backing array, which must stay intact for this request.
			arena = make([]byte, 0, n)
			*arenaBuf = arena
		}
		start := len(arena)
		arena = append(arena, b...)
		return arena[start:len(arena):len(arena)]
	}
	maxLine := a.cfg.MaxHeaderBytes
	if a.cfg.MaxRequestLineSize > 0 {
		maxLine = a.cfg.MaxRequestLineSize
	}
	line, err := readLineBytes(br, maxLine)
	if err == nil && a.cfg.MaxRequestLineSize > 0 && len(line) > a.cfg.MaxRequestLineSize {
		return nil, false, Err(414, "request line too large")
	}
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && br.Buffered() == 0 {
			return nil, false, errIdleTimeout // nothing of a new request arrived: not a slow client
		}
		return nil, false, err
	}
	if len(line) == 0 { // tolerate a leading blank line
		line, err = readLineBytes(br, a.cfg.MaxHeaderBytes)
		if err != nil {
			return nil, false, err
		}
	}
	line = keep(line)
	sp1 := bytes.IndexByte(line, ' ')
	if sp1 <= 0 {
		return nil, false, Err(400, "bad request line")
	}
	sp2Rel := bytes.IndexByte(line[sp1+1:], ' ')
	if sp2Rel < 0 {
		return nil, false, Err(400, "bad request line")
	}
	sp2 := sp1 + 1 + sp2Rel
	if sp2+1 >= len(line) || !bytes.HasPrefix(line[sp2+1:], []byte("HTTP/")) {
		return nil, false, Err(400, "bad request line")
	}
	method := internMethodBytes(line[:sp1])
	target := unsafeStr(line[sp1+1 : sp2])
	version := unsafeStr(line[sp2+1:])

	c := reuse
	if c == nil {
		c = getCtx(a)
	} else {
		c.app = a
	}
	c.method = method
	c.protocol = "http1"
	c.conn = conn
	if tc, ok := conn.(*tls.Conn); ok {
		st := tc.ConnectionState()
		c.tlsState = &st
	}
	if method == "CONNECT" {
		c.authority = target
		c.path = "/"
		if !strings.Contains(target, "/") {
			// authority-form: route on "*" wildcard or /tunnel style
			// handlers registered with app.Connect("*", ...) match via
			// wildcard; also expose target as path for exact matches.
			c.path = "/" + target
		}
	} else if strings.HasPrefix(target, "/") && !strings.Contains(target, "%") {
		// Fast path: origin-form without escapes (the common case).
		if i := strings.IndexByte(target, '?'); i >= 0 {
			c.path = target[:i]
			c.rawQuery = target[i+1:]
		} else {
			c.path = target
		}
		if c.path == "" {
			c.path = "/"
		}
	} else {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			// absolute-form or asterisk-form
			if target == "*" {
				c.path = "*"
			} else if u2, err2 := url.Parse(target); err2 == nil {
				c.path = u2.Path
				c.rawQuery = u2.RawQuery
				c.host = u2.Host
			} else {
				return nil, false, Err(400, "bad request target")
			}
		} else {
			c.path = u.Path
			c.rawQuery = u.RawQuery
		}
		if c.path == "" {
			c.path = "/"
		}
	}

	// Headers.
	total := len(line)
	var contentLength int64 = -1
	chunked := false
	keepAlive := version == "HTTP/1.1" && !a.cfg.DisableKeepAlive
	headerCount := 0
	expectContinue, expectSeen := false, false
	for {
		hl, err := readLineBytes(br, a.cfg.MaxHeaderBytes)
		if err != nil {
			return nil, false, err
		}
		hl = keep(hl)
		total += len(hl)
		if total > a.cfg.MaxHeaderBytes {
			return nil, false, Err(431, "headers too large")
		}
		if len(hl) == 0 {
			break
		}
		headerCount++
		if a.cfg.MaxHeaderCount > 0 && headerCount > a.cfg.MaxHeaderCount {
			return nil, false, Err(431, "too many headers")
		}
		i := bytes.IndexByte(hl, ':')
		if i <= 0 {
			return nil, false, Err(400, "bad header")
		}
		keyBytes := bytes.TrimSpace(hl[:i])
		valBytes := bytes.TrimSpace(hl[i+1:])
		key := internHeaderKeyBytes(keyBytes)
		val := unsafeStr(valBytes)
		if !c.setCommonHeader(key, val) {
			c.headers[key] = append(c.headers[key], val)
		}
		switch key {
		case "host":
			c.host = val
		case "content-length":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return nil, false, Err(400, "bad content-length")
			}
			if contentLength >= 0 && contentLength != n {
				return nil, false, Err(400, "conflicting content-length") // anti-smuggling
			}
			contentLength = n
		case "transfer-encoding":
			if containsFold(val, "chunked") {
				chunked = true
			}
		case "connection":
			if containsFold(val, "close") {
				keepAlive = false
			}
			if containsFold(val, "keep-alive") {
				keepAlive = true
			}
		case "expect":
			if !expectSeen { // first Expect wins, as c.Get returned it
				expectSeen = true
				expectContinue = strings.EqualFold(val, "100-continue")
			}
		}
	}
	if chunked && contentLength >= 0 {
		return nil, false, Err(400, "both chunked and content-length") // anti-smuggling
	}
	if a.cfg.RequestHeadHandler != nil {
		if err := a.cfg.RequestHeadHandler(c); err != nil {
			return nil, false, err
		}
	}
	if expectContinue && conn != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
	}

	// Body. (Read deadline managed coarsely by serveHTTP1.)
	// Per-route streaming: dispatch after headers for routes marked
	// .Streaming(), without the global StreamRequestBody switch.
	streamBody := a.cfg.StreamRequestBody
	if !streamBody && a.streamingRoutes.Load() {
		// Second router match only when a .Streaming() route
		// exists; the common app pays one atomic load.
		if rt := a.routeFor(method, c.host, c.path); rt != nil && rt.streaming {
			streamBody = true
		}
	}
	if streamBody && (chunked || contentLength > 0) {
		rem := contentLength
		if chunked {
			rem = -1
		}
		c.bodyReader = &bodyStreamReader{br: br, remaining: rem, max: a.cfg.MaxBodyBytes}
		if method == "HEAD" {
			c.headOnly = true
		}
		return c, keepAlive, nil
	}
	switch {
	case chunked:
		body, trailers, err := readChunkedTrailers(br, a.cfg.MaxBodyBytes, a.bodyPacer(conn))
		if err != nil {
			return nil, false, err
		}
		c.body, c.reqTrailers = body, trailers
	case contentLength > 0:
		if contentLength > a.cfg.MaxBodyBytes {
			return nil, false, Err(413, "body too large")
		}
		c.body = make([]byte, contentLength)
		if err := readFullPaced(br, c.body, a.bodyPacer(conn)); err != nil {
			return nil, false, err
		}
	}
	if method == "HEAD" {
		c.headOnly = true
	}
	return c, keepAlive, nil
}

func readLine(br *bufio.Reader, max int) (string, error) {
	line, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		// Long line: fall back to accumulating read.
		full, ferr := br.ReadString('\n')
		if ferr != nil {
			return "", ferr
		}
		combined := string(line) + full
		if len(combined) > max {
			return "", Err(431, "line too large")
		}
		return strings.TrimRight(combined, "\r\n"), nil
	}
	if err != nil {
		return "", err
	}
	if len(line) > max {
		return "", Err(431, "line too large")
	}
	// Trim CRLF without allocating beyond the string copy.
	end := len(line)
	for end > 0 && (line[end-1] == '\n' || line[end-1] == '\r') {
		end--
	}
	return string(line[:end]), nil
}

// readLineBytes reads a line for hot HTTP parsing without copying it into a
// string. The returned slice aliases bufio.Reader and is valid until the next
// buffer fill; callers must consume it during request parsing.
func readLineBytes(br *bufio.Reader, max int) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		full, ferr := br.ReadString('\n')
		if ferr != nil {
			return nil, ferr
		}
		combined := string(line) + full
		if len(combined) > max {
			return nil, Err(431, "line too large")
		}
		return []byte(strings.TrimRight(combined, "\r\n")), nil
	}
	if err != nil {
		return nil, err
	}
	if len(line) > max {
		return nil, Err(431, "line too large")
	}
	end := len(line)
	for end > 0 && (line[end-1] == '\n' || line[end-1] == '\r') {
		end--
	}
	return line[:end], nil
}

// forbiddenTrailer lists fields that must not be honored as trailers
// (RFC 9110 section 6.5.1): framing, routing, auth and cache control.
var forbiddenTrailer = map[string]bool{
	"content-length": true, "transfer-encoding": true, "host": true, "connection": true,
	"te": true, "trailer": true, "upgrade": true, "expect": true, "authorization": true,
	"cookie": true, "set-cookie": true, "proxy-authorization": true, "content-encoding": true,
	"content-type": true, "content-range": true, "cache-control": true, "max-forwards": true,
	"range": true, "if-match": true, "if-none-match": true, "if-modified-since": true,
	"if-unmodified-since": true, "if-range": true, "keep-alive": true,
}

const maxRequestTrailers = 64

func readChunked(br *bufio.Reader, max int64) ([]byte, error) {
	body, _, err := readChunkedTrailers(br, max, nil)
	return body, err
}

// readChunkedTrailers reads a chunked body and returns its trailer fields
// (lower-cased names, forbidden fields dropped).
func readChunkedTrailers(br *bufio.Reader, max int64, pace func(int)) ([]byte, map[string][]string, error) {
	var body []byte
	for {
		if pace != nil {
			pace(1024)
		}
		line, err := readLine(br, 8192)
		if err != nil {
			return nil, nil, err
		}
		sizeStr := strings.SplitN(line, ";", 2)[0]
		size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if err != nil || size < 0 {
			return nil, nil, Err(400, "bad chunk size")
		}
		if size == 0 {
			var trailers map[string][]string
			for n := 0; ; n++ {
				tl, err := readLine(br, 8192)
				if err != nil {
					return nil, nil, err
				}
				if tl == "" {
					return body, trailers, nil
				}
				if n >= maxRequestTrailers {
					return nil, nil, Err(431, "too many trailer fields")
				}
				name, val, ok := strings.Cut(tl, ":")
				name = strings.ToLower(strings.TrimSpace(name))
				if !ok || name == "" || strings.ContainsAny(name, " \t") {
					return nil, nil, Err(400, "bad trailer field")
				}
				if forbiddenTrailer[name] {
					continue
				}
				if trailers == nil {
					trailers = map[string][]string{}
				}
				trailers[name] = append(trailers[name], strings.TrimSpace(val))
			}
		}
		if int64(len(body))+size > max {
			return nil, nil, Err(413, "body too large")
		}
		start := len(body)
		body = append(body, make([]byte, size)...)
		if err := readFullPaced(br, body[start:], pace); err != nil {
			return nil, nil, err
		}
		// The chunk must end with a bare CRLF; anything else is a framing
		// error, not something to skip (request smuggling).
		if end, err := readLine(br, 8192); err != nil {
			return nil, nil, err
		} else if end != "" {
			return nil, nil, Err(400, "bad chunk terminator")
		}
	}
}

var respBufPool = sync.Pool{New: func() any {
	b := make([]byte, 0, 512)
	return &b
}}

func (a *App) writeResponse(bw io.Writer, c *ctx, keepAlive bool) error {
	bufPtr := respBufPool.Get().(*[]byte)
	err := a.writeResponseBuf(bw, c, keepAlive, bufPtr)
	if cap(*bufPtr) <= 64<<10 {
		respBufPool.Put(bufPtr)
	}
	return err
}

// writeResponseBuf is writeResponse with a caller-owned scratch
// buffer (per-connection on the goroutine engine: no pool get/put
// per request). *bufPtr is updated for reuse, or dropped to nil if
// it grew past 64 KiB so one large response does not pin memory on
// the connection.
func (a *App) writeResponseBuf(bw io.Writer, c *ctx, keepAlive bool, bufPtr *[]byte) error {
	if c.written {
		return nil
	}
	c.written = true
	status := c.status
	if status == 0 {
		status = 200
	}
	buf := (*bufPtr)[:0]
	defer func() {
		if cap(buf) <= 64<<10 {
			*bufPtr = buf
		} else {
			*bufPtr = nil
		}
	}()
	// Fast path: 200, keep-alive, no extra headers/trailers.
	if status == 200 && keepAlive && len(c.respHeader) == 0 && len(c.trailers) == 0 && a.cfg.AltSvc == "" && !c.headOnly {
		buf = append(buf, "HTTP/1.1 200 OK\r\n"...)
		if a.cfg.ServerHeader != "-" {
			buf = append(buf, "Server: "...)
			buf = append(buf, a.cfg.ServerHeader...)
			buf = append(buf, "\r\n"...)
		}
		if !a.cfg.DisableDate {
			buf = append(buf, "Date: "...)
			buf = append(buf, cachedDate()...)
			buf = append(buf, "\r\n"...)
		}
		bodyLen := c.respLen()
		ct := c.contentType
		if ct == "" && bodyLen > 0 {
			ct = "text/plain; charset=utf-8"
		}
		if ct != "" {
			buf = append(buf, "Content-Type: "...)
			buf = append(buf, ct...)
			buf = append(buf, "\r\n"...)
		}
		buf = append(buf, "Content-Length: "...)
		buf = strconv.AppendInt(buf, int64(bodyLen), 10)
		buf = append(buf, "\r\n\r\n"...)
		buf = c.appendRespBody(buf)
		_, err := bw.Write(buf)
		return err
	}
	buf = append(buf, "HTTP/1.1 "...)
	buf = strconv.AppendInt(buf, int64(status), 10)
	buf = append(buf, ' ')
	buf = append(buf, statusText(status)...)
	buf = append(buf, "\r\n"...)
	if a.cfg.ServerHeader != "-" {
		buf = append(buf, "Server: "...)
		buf = append(buf, a.cfg.ServerHeader...)
		buf = append(buf, "\r\n"...)
	}
	if !a.cfg.DisableDate {
		buf = append(buf, "Date: "...)
		buf = append(buf, cachedDate()...)
		buf = append(buf, "\r\n"...)
	}
	if a.cfg.AltSvc != "" {
		buf = append(buf, "Alt-Svc: "...)
		buf = append(buf, a.cfg.AltSvc...)
		buf = append(buf, "\r\n"...)
	}
	hasCT := c.contentType != ""
	if hasCT {
		buf = append(buf, "Content-Type: "...)
		buf = append(buf, c.contentType...)
		buf = append(buf, "\r\n"...)
	}
	for k, vs := range c.respHeader {
		if !validHeaderName(k) {
			continue
		}
		if k == "Content-Type" {
			hasCT = true
		}
		for _, v := range vs {
			if !validHeaderValue(v) {
				continue
			}
			buf = append(buf, k...)
			buf = append(buf, ": "...)
			buf = append(buf, v...)
			buf = append(buf, "\r\n"...)
		}
	}
	if !hasCT && c.respLen() > 0 {
		buf = append(buf, "Content-Type: text/plain; charset=utf-8\r\n"...)
	}
	if !keepAlive {
		buf = append(buf, "Connection: close\r\n"...)
	}
	if status == 204 || status == 304 {
		buf = append(buf, "Content-Length: 0\r\n\r\n"...)
		_, err := bw.Write(buf)
		return err
	}
	if len(c.trailers) > 0 {
		// Chunked encoding so trailers can follow the body.
		buf = append(buf, "Transfer-Encoding: chunked\r\nTrailer: "...)
		first := true
		for k := range c.trailers {
			if !first {
				buf = append(buf, ", "...)
			}
			first = false
			buf = append(buf, k...)
		}
		buf = append(buf, "\r\n\r\n"...)
		if !c.headOnly && c.respLen() > 0 {
			buf = strconv.AppendInt(buf, int64(c.respLen()), 16)
			buf = append(buf, "\r\n"...)
			buf = c.appendRespBody(buf)
			buf = append(buf, "\r\n"...)
		}
		buf = append(buf, "0\r\n"...)
		for k, vs := range c.trailers {
			for _, v := range vs {
				buf = append(buf, k...)
				buf = append(buf, ": "...)
				buf = append(buf, v...)
				buf = append(buf, "\r\n"...)
			}
		}
		buf = append(buf, "\r\n"...)
		_, err := bw.Write(buf)
		return err
	}
	buf = append(buf, "Content-Length: "...)
	buf = strconv.AppendInt(buf, int64(c.lenOr(c.respLen())), 10)
	buf = append(buf, "\r\n\r\n"...)
	if !c.headOnly {
		buf = c.appendRespBody(buf)
	}
	_, err := bw.Write(buf)
	return err
}

// Tunnel dials addr and proxies bytes both ways (CONNECT handler helper).
// It hijacks the connection; the handler should return afterwards.
func (c *ctx) Tunnel(addr string) error {
	upstream, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return Err(502, "tunnel dial failed")
	}
	defer upstream.Close()
	var client net.Conn
	if c.conn != nil {
		client = c.conn
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	} else {
		return Err(501, "tunnel not supported on this transport")
	}
	c.streaming = true
	c.written = true
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	return nil
}

// internMethod returns the canonical method string without allocating
// for already-uppercase known methods.
func internMethod(m string) string {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
		"QUERY", "CONNECT", "TRACE", "EXCHANGE":
		return m
	}
	return strings.ToUpper(m)
}

var commonHeaderKeys = map[string]string{
	"host": "host", "Host": "host",
	"content-type": "content-type", "Content-Type": "content-type",
	"content-length": "content-length", "Content-Length": "content-length",
	"user-agent": "user-agent", "User-Agent": "user-agent",
	"accept": "accept", "Accept": "accept",
	"accept-encoding": "accept-encoding", "Accept-Encoding": "accept-encoding",
	"accept-language": "accept-language", "Accept-Language": "accept-language",
	"authorization": "authorization", "Authorization": "authorization",
	"cookie": "cookie", "Cookie": "cookie",
	"connection": "connection", "Connection": "connection",
	"transfer-encoding": "transfer-encoding", "Transfer-Encoding": "transfer-encoding",
	"cache-control": "cache-control", "Cache-Control": "cache-control",
	"referer": "referer", "Referer": "referer",
	"origin": "origin", "Origin": "origin",
	"x-request-id": "x-request-id", "X-Request-Id": "x-request-id",
	"if-none-match": "if-none-match", "If-None-Match": "if-none-match",
	"if-modified-since": "if-modified-since", "If-Modified-Since": "if-modified-since",
	"expect": "expect", "Expect": "expect",
}

func internHeaderKey(k string) string {
	if v, ok := commonHeaderKeys[k]; ok {
		return v
	}
	return strings.ToLower(k)
}

// internMethodBytes returns a canonical method string without copying
// for known methods.
func internMethodBytes(b []byte) string {
	switch string(b) {
	case "GET":
		return "GET"
	case "POST":
		return "POST"
	case "PUT":
		return "PUT"
	case "PATCH":
		return "PATCH"
	case "DELETE":
		return "DELETE"
	case "HEAD":
		return "HEAD"
	case "OPTIONS":
		return "OPTIONS"
	case "QUERY":
		return "QUERY"
	case "CONNECT":
		return "CONNECT"
	case "TRACE":
		return "TRACE"
	case "EXCHANGE":
		return "EXCHANGE"
	}
	return strings.ToUpper(string(b))
}

func internHeaderKeyBytes(b []byte) string {
	// Switch on the common canonical/title forms first: length +
	// memcmp dispatch beats hashing the key into commonHeaderKeys.
	// The map remains the fallback for every other spelling, so the
	// result is identical for all inputs.
	switch string(b) {
	case "host", "Host":
		return "host"
	case "content-type", "Content-Type":
		return "content-type"
	case "content-length", "Content-Length":
		return "content-length"
	case "user-agent", "User-Agent":
		return "user-agent"
	case "accept", "Accept":
		return "accept"
	case "accept-encoding", "Accept-Encoding":
		return "accept-encoding"
	case "accept-language", "Accept-Language":
		return "accept-language"
	case "authorization", "Authorization":
		return "authorization"
	case "cookie", "Cookie":
		return "cookie"
	case "connection", "Connection":
		return "connection"
	case "transfer-encoding", "Transfer-Encoding":
		return "transfer-encoding"
	case "cache-control", "Cache-Control":
		return "cache-control"
	case "referer", "Referer":
		return "referer"
	case "origin", "Origin":
		return "origin"
	case "x-request-id", "X-Request-Id":
		return "x-request-id"
	case "if-none-match", "If-None-Match":
		return "if-none-match"
	case "if-modified-since", "If-Modified-Since":
		return "if-modified-since"
	case "expect", "Expect":
		return "expect"
	}
	// string(b) in map lookup does not allocate.
	if v, ok := commonHeaderKeys[string(b)]; ok {
		return v
	}
	return strings.ToLower(string(b))
}

const bodyPaceChunk = 32 << 10

// bodyPaceGrace is the fixed allowance per body chunk (a var so tests can shrink it).
var bodyPaceGraceNS atomic.Int64

func init() { bodyPaceGraceNS.Store(int64(5 * time.Second)) }

var errIdleTimeout = errors.New("vayu: idle connection timed out")

// bodyPacer returns a function that arms conn's read deadline for the next n
// body bytes: a fixed 5s allowance plus n at MinBodyRate. nil when disabled.
func (a *App) bodyPacer(conn net.Conn) func(int) {
	rate := a.cfg.MinBodyRate
	if rate <= 0 || conn == nil {
		return nil // off unless configured or Hardened
	}
	return func(n int) {
		d := time.Duration(bodyPaceGraceNS.Load()) + time.Duration(n)*time.Second/time.Duration(rate)
		_ = conn.SetReadDeadline(time.Now().Add(d))
	}
}

// readFullPaced is io.ReadFull that re-arms the deadline before each chunk.
func readFullPaced(br *bufio.Reader, buf []byte, pace func(int)) error {
	for len(buf) > 0 {
		n := len(buf)
		if n > bodyPaceChunk {
			n = bodyPaceChunk
		}
		if pace != nil {
			pace(n)
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

var crlfcrlf = []byte("\r\n\r\n")

// headReader enforces ReadHeaderTimeout without a per-request Peek or extra
// syscalls: when the first read of a request does not already contain the
// whole head (no CRLFCRLF), it arms a hard deadline for the rest. A head
// that arrives in one read, the normal case, costs one bytes.Contains.
type headReader struct {
	conn    net.Conn
	hdr     time.Duration
	expect  bool // next successful read is the start of a request
	started bool // this request has received at least one byte
	armed   bool // the header deadline is currently set
}

func (h *headReader) Read(p []byte) (int, error) {
	n, err := h.conn.Read(p)
	if n > 0 && h.expect {
		h.expect, h.started = false, true
		if h.hdr > 0 && !bytes.Contains(p[:n], crlfcrlf) {
			_ = h.conn.SetReadDeadline(time.Now().Add(h.hdr))
			h.armed = true
		}
	}
	return n, err
}
