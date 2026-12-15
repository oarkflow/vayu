package vayu

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Listen starts the HTTP server (blocking). TCP serves HTTP/1.1 (+WS/SSE);
// with ListenTLS, ALPN negotiates HTTP/2 (stdlib) or HTTP/1.1 (fast path).
func (a *App) Listen(addr string) error {
	if err := a.checkProtocols(); err != nil {
		return err
	}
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
	return nil
}

// waitShutdown blocks until Shutdown or SIGINT/SIGTERM (graceful).
func (a *App) waitShutdown() {
	if a.cfg.DisableSignals {
		<-a.done
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-a.done:
	case <-sig:
		_ = a.Shutdown(context.Background())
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
	if a.cfg.Reactor == "io_uring" {
		if err := a.startIOUring(addr); err == nil {
			return nil
		}
		// Fall back to epoll (sandbox/old kernel blocks io_uring).
		return a.startEpoll(addr)
	}
	if a.cfg.Reactor == "epoll" {
		return a.startEpoll(addr)
	}
	if n := a.cellCount(); n > 1 {
		if err := a.startCells(addr, n); err == nil {
			return nil
		}
		// fall through to single listener if reuseport unavailable
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	a.registerListener(ln)
	go a.acceptLoop(ln, nil)
	return nil
}

// StartTLS starts a TLS listener without blocking.
func (a *App) StartTLS(addr, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	return a.StartTLSConfig(addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
}

// StartTLSConfig starts a TLS listener with a custom config (SNI, mTLS...).
func (a *App) StartTLSConfig(addr string, tc *tls.Config) error {
	if len(tc.NextProtos) == 0 {
		tc.NextProtos = []string{"h2", "http/1.1"}
	}
	ln, err := tls.Listen("tcp", addr, tc)
	if err != nil {
		return err
	}
	a.registerListener(ln)
	go a.acceptLoop(ln, tc)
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

func (a *App) acceptLoop(ln net.Listener, tc *tls.Config) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if a.isClosing() {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if a.cfg.MaxConns > 0 {
			a.mu.Lock()
			full := len(a.active) >= a.cfg.MaxConns
			a.mu.Unlock()
			if full {
				// Shed load: 503 + close rather than queue unboundedly.
				_, _ = conn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 1\r\n\r\n"))
				conn.Close()
				continue
			}
		}
		a.conns.Add(1)
		a.mu.Lock()
		a.active[conn] = true
		a.mu.Unlock()
		for _, fn := range a.hooks.OnConnection {
			fn(conn)
		}
		go func() {
			defer a.conns.Done()
			defer func() {
				a.mu.Lock()
				delete(a.active, conn)
				a.mu.Unlock()
			}()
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
			_ = conn.SetDeadline(time.Now().Add(a.cfg.ReadTimeout))
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			_ = conn.SetDeadline(time.Time{})
			if tlsConn.ConnectionState().NegotiatedProtocol == "h2" &&
				a.cfg.Protocols&HTTP2 != 0 {
				a.serveHTTP2(conn)
				return
			}
		}
	}
	a.serveHTTP1(conn)
}

// serveHTTP2 hands one TLS connection to the stdlib HTTP/2 server, which
// dispatches into the same router/handlers via the adapter.
func (a *App) serveHTTP2(conn net.Conn) {
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	srv := &http.Server{
		Handler:           http.HandlerFunc(a.stdHandler),
		ReadHeaderTimeout: a.cfg.ReadTimeout,
		IdleTimeout:       a.cfg.IdleTimeout,
		Protocols:         protos,
	}
	a.mu.Lock()
	a.servers = append(a.servers, srv)
	a.mu.Unlock()
	_ = srv.Serve(&oneConnListener{conn: conn, closed: make(chan struct{})})
}

type oneConnListener struct {
	conn   net.Conn
	served bool
	closed chan struct{}
	once   sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.served {
		<-l.closed
		return nil, net.ErrClosed
	}
	l.served = true
	return l.conn, nil
}
func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.conn.Close()
}
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// ---- HTTP/1.1 fast path ----

func (a *App) serveHTTP1(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 8192)
	bw := bufio.NewWriterSize(conn, 8192)
	var deadlineSet time.Time
	for {
		if a.isClosing() {
			return
		}
		// Refresh deadlines coarsely (syscall per request is costly);
		// 5s granularity is fine for idle/write timeouts.
		if time.Since(deadlineSet) > 5*time.Second {
			_ = conn.SetReadDeadline(time.Now().Add(a.cfg.IdleTimeout))
			_ = conn.SetWriteDeadline(time.Now().Add(a.cfg.WriteTimeout + a.cfg.IdleTimeout))
			deadlineSet = time.Now()
		}
		c, keepAlive, err := a.readRequest(conn, br)
		if err != nil {
			if err != io.EOF && !errors.Is(err, net.ErrClosed) {
				writeSimpleError(bw, err)
			}
			return
		}
		c.bufReader = br
		c.flushFn = func(b []byte) error {
			if _, err := bw.Write(b); err != nil {
				return err
			}
			return bw.Flush()
		}
		a.dispatch(c)
		if c.streaming || c.ws != nil {
			// SSE/WS handlers already wrote to the wire.
			return
		}
		if err := a.writeResponse(bw, c, keepAlive); err != nil {
			return
		}
		if err := bw.Flush(); err != nil {
			putCtx(c)
			return
		}
		putCtx(c)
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
		status, http.StatusText(status))
	_ = bw.Flush()
}

func (a *App) readRequest(conn net.Conn, br *bufio.Reader) (*ctx, bool, error) {
	// Request line.
	line, err := readLine(br, a.cfg.MaxHeaderBytes)
	if err != nil {
		return nil, false, err
	}
	if line == "" { // tolerate a leading blank line
		line, err = readLine(br, a.cfg.MaxHeaderBytes)
		if err != nil {
			return nil, false, err
		}
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return nil, false, Err(400, "bad request line")
	}
	method := internMethod(parts[0])
	target := parts[1]
	version := parts[2]

	c := getCtx(a)
	c.method = method
	c.protocol = "http1"
	c.conn = conn
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		c.remoteIP = ra.IP.String()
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
	keepAlive := version == "HTTP/1.1"
	for {
		hl, err := readLine(br, a.cfg.MaxHeaderBytes)
		if err != nil {
			return nil, false, err
		}
		total += len(hl)
		if total > a.cfg.MaxHeaderBytes {
			return nil, false, Err(431, "headers too large")
		}
		if hl == "" {
			break
		}
		i := strings.IndexByte(hl, ':')
		if i <= 0 {
			return nil, false, Err(400, "bad header")
		}
		key := internHeaderKey(strings.TrimSpace(hl[:i]))
		val := strings.TrimSpace(hl[i+1:])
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
			if strings.Contains(strings.ToLower(val), "chunked") {
				chunked = true
			}
		case "connection":
			lv := strings.ToLower(val)
			if strings.Contains(lv, "close") {
				keepAlive = false
			}
			if strings.Contains(lv, "keep-alive") {
				keepAlive = true
			}
		}
	}
	if chunked && contentLength >= 0 {
		return nil, false, Err(400, "both chunked and content-length") // anti-smuggling
	}
	if strings.EqualFold(c.Get("Expect"), "100-continue") {
		_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
	}

	// Body. (Read deadline managed coarsely by serveHTTP1.)
	switch {
	case chunked:
		body, err := readChunked(br, a.cfg.MaxBodyBytes)
		if err != nil {
			return nil, false, err
		}
		c.body = body
	case contentLength > 0:
		if contentLength > a.cfg.MaxBodyBytes {
			return nil, false, Err(413, "body too large")
		}
		c.body = make([]byte, contentLength)
		if _, err := io.ReadFull(br, c.body); err != nil {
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

func readChunked(br *bufio.Reader, max int64) ([]byte, error) {
	var body []byte
	for {
		line, err := readLine(br, 8192)
		if err != nil {
			return nil, err
		}
		sizeStr := strings.SplitN(line, ";", 2)[0]
		size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if err != nil || size < 0 {
			return nil, Err(400, "bad chunk size")
		}
		if size == 0 {
			// trailers until blank line
			for {
				tl, err := readLine(br, 8192)
				if err != nil {
					return nil, err
				}
				if tl == "" {
					return body, nil
				}
			}
		}
		if int64(len(body))+size > max {
			return nil, Err(413, "body too large")
		}
		start := len(body)
		body = append(body, make([]byte, size)...)
		if _, err := io.ReadFull(br, body[start:]); err != nil {
			return nil, err
		}
		// trailing CRLF
		if _, err := readLine(br, 8192); err != nil {
			return nil, err
		}
	}
}

var respBufPool = sync.Pool{New: func() any {
	b := make([]byte, 0, 512)
	return &b
}}

func (a *App) writeResponse(bw *bufio.Writer, c *ctx, keepAlive bool) error {
	if c.written {
		return nil
	}
	c.written = true
	status := c.status
	if status == 0 {
		status = 200
	}
	bufPtr := respBufPool.Get().(*[]byte)
	buf := (*bufPtr)[:0]
	defer func() {
		if cap(buf) <= 64<<10 {
			*bufPtr = buf
			respBufPool.Put(bufPtr)
		}
	}()
	buf = append(buf, "HTTP/1.1 "...)
	buf = strconv.AppendInt(buf, int64(status), 10)
	buf = append(buf, ' ')
	buf = append(buf, http.StatusText(status)...)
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
		if k == "Content-Type" {
			hasCT = true
		}
		for _, v := range vs {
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
	buf = strconv.AppendInt(buf, int64(c.respLen()), 10)
	buf = append(buf, "\r\n\r\n"...)
	if !c.headOnly {
		buf = c.appendRespBody(buf)
	}
	_, err := bw.Write(buf)
	return err
}

// ---- stdlib adapter (HTTP/2 and embedding) ----

// ServeHTTP implements http.Handler, so an App can be mounted in any
// stdlib server (this is also the HTTP/2 path).
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.stdHandler(w, r) }

func (a *App) stdHandler(w http.ResponseWriter, r *http.Request) {
	c := getCtx(a)
	c.method = internMethod(r.Method)
	c.path = r.URL.Path
	if c.path == "" {
		c.path = "/"
	}
	c.rawQuery = r.URL.RawQuery
	c.host = r.Host
	c.authority = r.Host
	c.protocol = "http1"
	if r.ProtoMajor == 2 {
		c.protocol = "http2"
	}
	c.reqCtx = r.Context()
	c.stdReq = r
	c.stdResp = w
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		c.remoteIP = host
	}
	for k, vs := range r.Header {
		c.headers[internHeaderKey(k)] = append([]string{}, vs...)
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, a.cfg.MaxBodyBytes+1))
		if err == nil {
			if int64(len(body)) > a.cfg.MaxBodyBytes {
				http.Error(w, "body too large", 413)
				return
			}
			c.body = body
		}
	}
	if c.method == "HEAD" {
		c.headOnly = true
	}
	c.flushFn = func(b []byte) error {
		if _, err := w.Write(b); err != nil {
			return err
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		return nil
	}
	a.dispatch(c)
	if c.streaming || c.ws != nil || c.written {
		return
	}
	h := w.Header()
	if c.contentType != "" {
		h.Set("Content-Type", c.contentType)
	}
	for k, vs := range c.respHeader {
		h[k] = append([]string{}, vs...)
	}
	if a.cfg.ServerHeader != "-" {
		h.Set("Server", a.cfg.ServerHeader)
	}
	if a.cfg.AltSvc != "" {
		h.Set("Alt-Svc", a.cfg.AltSvc)
	}
	status := c.status
	if status == 0 {
		status = 200
	}
	if status != 204 && status != 304 {
		h.Set("Content-Length", strconv.Itoa(c.respLen()))
	}
	if len(c.trailers) > 0 {
		keys := make([]string, 0, len(c.trailers))
		for k := range c.trailers {
			keys = append(keys, k)
		}
		h.Set("Trailer", strings.Join(keys, ", "))
	}
	w.WriteHeader(status)
	if !c.headOnly && c.respLen() > 0 {
		if c.bodyStr != "" {
			_, _ = io.WriteString(w, c.bodyStr)
		} else {
			_, _ = w.Write(c.respBody)
		}
	}
	for k, vs := range c.trailers {
		for _, v := range vs {
			h.Add(http.TrailerPrefix+k, v)
		}
	}
	putCtx(c)
}

// StdRequest returns the underlying *http.Request on the stdlib/H2 path.
func (c *ctx) StdRequest() *http.Request { return c.stdReq }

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
	} else if hj, ok := c.stdResp.(http.Hijacker); ok {
		conn, brw, err := hj.Hijack()
		if err != nil {
			return err
		}
		client = conn
		_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = brw.Flush()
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
	// string(b) in map lookup does not allocate.
	if v, ok := commonHeaderKeys[string(b)]; ok {
		return v
	}
	return strings.ToLower(string(b))
}
