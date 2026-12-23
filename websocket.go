package vayu

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// WS message types.
const (
	WSTextMessage   = 1
	WSBinaryMessage = 2
	WSCloseMessage  = 8
	WSPingMessage   = 9
	WSPongMessage   = 10

	TextMessage   = WSTextMessage
	BinaryMessage = WSBinaryMessage
)

// WSConn is a WebSocket connection (RFC 6455, server side).
type WSConn struct {
	conn    net.Conn
	w       io.Writer // frame writer (conn, or H2 response writer)
	r       io.Reader
	mu      sync.Mutex
	maxMsg  int64
	closed  bool
	OnPing  func(data []byte)
	OnClose func(code int, reason string)
}

var errWSClosed = errors.New("vayu: websocket closed")

// WS registers a WebSocket route. The handler calls c.WebSocket() to
// upgrade, then loops on ReadMessage/WriteMessage.
func (a *App) WS(path string, h Handler) *Route {
	return a.Get(path, h)
}

// WebSocket upgrades the request to WebSocket. Call once per handler.
func (c *ctx) WebSocket() (*WSConn, error) {
	if c.ws != nil {
		return c.ws, nil
	}
	c.path = strings.Clone(c.path)
	c.rawQuery = strings.Clone(c.rawQuery)
	if c.conn != nil {
		_ = c.conn.SetDeadline(time.Time{})
	}
	if !c.wsOriginAllowed() {
		return nil, Err(403, "websocket origin not allowed")
	}
	isH2Connect := (c.protocol == "http2" || c.protocol == "http3") && c.method == "CONNECT"
	if !isH2Connect && !strings.EqualFold(c.Get("Upgrade"), "websocket") {
		return nil, Err(426, "websocket upgrade required")
	}
	key := c.Get("Sec-Websocket-Key")
	if key == "" && !isH2Connect {
		return nil, Err(400, "missing Sec-WebSocket-Key")
	}
	accept := wsAcceptKey(key)
	maxMsg := c.app.cfg.WebSocketMaxMessageBytes
	if maxMsg <= 0 {
		maxMsg = 16 << 20
	}
	ws := &WSConn{maxMsg: maxMsg}
	if c.conn != nil {
		ws.conn = c.conn
		ws.w = c.conn
		ws.r = c.bufReader
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
		if _, err := io.WriteString(c.conn, resp); err != nil {
			return nil, err
		}
	} else if c.h3wsR != nil {
		// WebSocket over HTTP/3 Extended CONNECT (RFC 9220): frames
		// travel in DATA frames on the request stream.
		ws.r = c.h3wsR
		ws.w = c.h3wsW
	} else {
		return nil, Err(501, "websocket not supported on this transport")
	}
	c.app.CountEvent("websocket_upgrades", 1)
	c.ws = ws
	c.streaming = true
	c.written = true
	return ws, nil
}

func wsAcceptKey(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// SetReadDeadline sets the read deadline.
func (ws *WSConn) SetReadDeadline(t time.Time) {
	if ws.conn != nil {
		_ = ws.conn.SetReadDeadline(t)
	}
}

// ReadMessage reads one complete message (fragmentation reassembled,
// ping auto-answered with pong). Returns message type and payload.
func (ws *WSConn) ReadMessage() (int, []byte, error) {
	var msgType int
	var payload []byte
	for {
		fin, op, data, err := ws.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case WSPingMessage:
			_ = ws.writeFrame(WSPongMessage, data)
			if ws.OnPing != nil {
				ws.OnPing(data)
			}
			continue
		case WSPongMessage:
			continue
		case WSCloseMessage:
			code, reason := 1000, ""
			if len(data) >= 2 {
				code = int(binary.BigEndian.Uint16(data))
				reason = string(data[2:])
			}
			if ws.OnClose != nil {
				ws.OnClose(code, reason)
			}
			_ = ws.writeFrame(WSCloseMessage, data)
			ws.Close()
			return WSCloseMessage, data, errWSClosed
		case 0: // continuation
			payload = append(payload, data...)
		default: // text/binary
			msgType = op
			payload = append(payload[:0], data...)
		}
		if int64(len(payload)) > ws.maxMsg {
			ws.Close()
			return 0, nil, Err(1009, "message too large")
		}
		if fin {
			return msgType, payload, nil
		}
	}
}

func (ws *WSConn) readFrame() (bool, int, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(ws.r, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin := hdr[0]&0x80 != 0
	op := int(hdr[0] & 0x0f)
	masked := hdr[1]&0x80 != 0
	length := int64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(ws.r, b[:]); err != nil {
			return false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(ws.r, b[:]); err != nil {
			return false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(b[:]))
	}
	if length < 0 || length > ws.maxMsg {
		return false, 0, nil, Err(1009, "frame too large")
	}
	if !masked {
		return false, 0, nil, Err(1002, "client frames must be masked")
	}
	var mask [4]byte
	if _, err := io.ReadFull(ws.r, mask[:]); err != nil {
		return false, 0, nil, err
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(ws.r, data); err != nil {
		return false, 0, nil, err
	}
	for i := range data {
		data[i] ^= mask[i%4]
	}
	return fin, op, data, nil
}

func (ws *WSConn) writeFrame(op int, data []byte) error {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.closed {
		return errWSClosed
	}
	var hdr []byte
	hdr = append(hdr, 0x80|byte(op))
	switch {
	case len(data) < 126:
		hdr = append(hdr, byte(len(data)))
	case len(data) <= 0xffff:
		hdr = append(hdr, 126, byte(len(data)>>8), byte(len(data)))
	default:
		hdr = append(hdr, 127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(data)))
		hdr = append(hdr, b[:]...)
	}
	w := ws.w
	if w == nil {
		w = ws.conn
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

// WriteMessage sends a text or binary message.
func (ws *WSConn) WriteMessage(msgType int, data []byte) error {
	return ws.writeFrame(msgType, data)
}

// WriteText sends a text message.
func (ws *WSConn) WriteText(s string) error { return ws.writeFrame(WSTextMessage, []byte(s)) }

// Ping sends a ping.
func (ws *WSConn) Ping(data []byte) error { return ws.writeFrame(WSPingMessage, data) }

// Close closes the connection.
func (ws *WSConn) Close() error {
	ws.mu.Lock()
	already := ws.closed
	ws.closed = true
	ws.mu.Unlock()
	if already || ws.conn == nil {
		return nil
	}
	return ws.conn.Close()
}

// ---- SSE ----

// SSE registers a Server-Sent Events route.
func (a *App) SSE(path string, h Handler) *Route { return a.Get(path, h) }

// StartSSE begins an SSE stream (headers + chunked/flush setup).
func (c *ctx) StartSSE() error {
	if c.streaming {
		return nil
	}
	c.path = strings.Clone(c.path)
	c.rawQuery = strings.Clone(c.rawQuery)
	if c.conn != nil {
		_ = c.conn.SetDeadline(time.Time{})
	}
	c.Set("Content-Type", "text/event-stream")
	c.Set("Cache-Control", "no-cache")
	c.Set("Connection", "keep-alive")
	c.Set("X-Accel-Buffering", "no")
	if c.conn != nil {
		var b strings.Builder
		b.WriteString("HTTP/1.1 200 OK\r\n")
		if c.contentType != "" {
			fmt.Fprintf(&b, "Content-Type: %s\r\n", c.contentType)
		}
		for k, vs := range c.respHeader {
			for _, v := range vs {
				fmt.Fprintf(&b, "%s: %s\r\n", k, v)
			}
		}
		b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
		if err := c.flushFn([]byte(b.String())); err != nil {
			return err
		}
	}
	c.streaming = true
	c.written = true
	return nil
}

func (c *ctx) sseWrite(payload string) error {
	if err := c.StartSSE(); err != nil {
		return err
	}
	if c.conn != nil {
		chunk := fmt.Sprintf("%x\r\n%s\r\n", len(payload), payload)
		return c.flushFn([]byte(chunk))
	}
	return c.flushFn([]byte(payload))
}

// SSEvent sends one SSE event. data may be string, []byte, or JSON-marshalable.
func (c *ctx) SSEvent(event string, data any) error {
	var payload string
	switch v := data.(type) {
	case string:
		payload = v
	case []byte:
		payload = string(v)
	default:
		b, err := jsonMarshal(v)
		if err != nil {
			return err
		}
		payload = string(b)
	}
	var b strings.Builder
	if event != "" {
		fmt.Fprintf(&b, "event: %s\n", event)
	}
	for _, line := range strings.Split(payload, "\n") {
		fmt.Fprintf(&b, "data: %s\n", line)
	}
	b.WriteString("\n")
	return c.sseWrite(b.String())
}

// SSEComment sends an SSE comment (heartbeat).
func (c *ctx) SSEComment(s string) error { return c.sseWrite(": " + s + "\n\n") }

// LastEventID returns the client's Last-Event-ID header (resume support).
func (c *ctx) LastEventID() string { return c.Get("Last-Event-Id") }

var _ = bufio.NewReader

// SetMaxMessage overrides the inbound message size limit for this connection.
// Larger frames or reassembled messages close the connection with 1009.
func (ws *WSConn) SetMaxMessage(n int64) {
	if n > 0 {
		ws.maxMsg = n
	}
}

// wsOriginAllowed defends against cross-site WebSocket hijacking: browsers
// send an Origin header on upgrades and attach cookies automatically, so a
// foreign page could otherwise drive an authenticated socket.
func (c *ctx) wsOriginAllowed() bool {
	if !c.app.cfg.WebSocketCheckOrigin && len(c.app.cfg.WebSocketAllowedOrigins) == 0 {
		return true // origin checking is opt-in (Hardened or an allow-list)
	}
	origin := c.Get("Origin")
	if origin == "" {
		return true
	}
	for _, o := range c.app.cfg.WebSocketAllowedOrigins {
		if o == "*" || strings.EqualFold(o, origin) {
			return true
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	host := c.host
	if host == "" {
		host = c.Get("Host")
	}
	return strings.EqualFold(u.Host, host)
}
