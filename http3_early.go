//go:build !vayu_lite

package vayu

import (
	"strings"
)

// H3 early dispatch + WebTransport.
//
// Early dispatch: when HEADERS are complete and the route is
// streaming (.Streaming() or Config.StreamRequestBody), the
// handler is dispatched immediately in its own goroutine and DATA
// frames feed its BodyReader as they arrive — the handler no
// longer waits for FIN. Non-streaming routes keep the buffered
// path. WebTransport: extended CONNECT (:protocol=webtransport)
// creates a session; QUIC DATAGRAM frames with the session's
// quarter-stream-id are routed to it, and SendDatagram replies
// on the same connection.

// parseH3Frames parses complete frames from buf, returning
// headers, data payloads and bytes consumed.
func (c *quicConnState) parseH3Frames(st *h3Stream, buf []byte) (headers [][2]string, data [][]byte, consumed int) {
	for len(buf) > 0 {
		ft, payload, used, err := DecodeH3Frame(buf)
		if err != nil {
			break
		}
		buf = buf[used:]
		consumed += used
		switch ft {
		case H3FrameHeaders:
			var decoded [][2]string
			var err error
			if c.app.cfg.QPACKCapacity > 0 && c.qpack != nil {
				decoded, err = c.qpack.decodeBlock(payload)
				if err == nil {
					c.sendQPACKSectionAck(st.id)
				}
			} else {
				decoded, err = DecodeQPACKHeaders(payload)
			}
			if err == nil {
				headers = append(headers, decoded...)
			}
		case H3FrameData:
			data = append(data, append([]byte{}, payload...))
		}
	}
	return headers, data, consumed
}

func h3Header(headers [][2]string, name string) string {
	for _, h := range headers {
		if h[0] == name {
			return h[1]
		}
	}
	return ""
}

func (c *quicConnState) buildH3Ctx(headers [][2]string) *ctx {
	ctx := getCtx(c.app)
	ctx.protocol = "http3"
	ctx.tlsState = c.tlsConnectionState()
	ctx.remoteIP = c.remote.IP.String()
	for _, h := range headers {
		switch h[0] {
		case ":method":
			ctx.method = strings.ToUpper(h[1])
		case ":path":
			if i := strings.Index(h[1], "?"); i >= 0 {
				ctx.path = h[1][:i]
				ctx.rawQuery = h[1][i+1:]
			} else {
				ctx.path = h[1]
			}
		case ":authority":
			ctx.host = h[1]
		case ":scheme", ":protocol":
			ctx.SetExt("h3"+h[0], h[1])
		default:
			ctx.headers[strings.ToLower(h[0])] = append(
				ctx.headers[strings.ToLower(h[0])], h[1])
		}
	}
	if ctx.method == "" {
		ctx.method = "GET"
	}
	if ctx.path == "" {
		ctx.path = "/"
	}
	if ctx.method == "HEAD" {
		ctx.headOnly = true
	}
	return ctx
}

// tryEarlyDispatch dispatches on HEADERS for streaming routes and
// WebTransport CONNECT. Returns true when it took the stream.
func (c *quicConnState) tryEarlyDispatch(st *h3Stream) bool {
	if st.handled {
		return false
	}
	headers, data, consumed := c.parseH3Frames(st, st.buf)
	if len(headers) == 0 {
		return false
	}
	method := strings.ToUpper(h3Header(headers, ":method"))
	if st.early {
		// Kavach per-route 0-RTT policy: only routes explicitly marked
		// ReplaySafe (idempotent + no auth dependence), and only
		// without an Authorization header, may be served from
		// replayable early data. Everything else gets 425.
		earlyPath := h3Header(headers, ":path")
		if i := strings.Index(earlyPath, "?"); i >= 0 {
			earlyPath = earlyPath[:i]
		}
		if !c.app.earlyDataAllowed(method, h3Header(headers, ":authority"), earlyPath, headers) {
			st.handled = true
			c.respondTooEarly(st)
			return true
		}
	}
	protocol := h3Header(headers, ":protocol")
	path := h3Header(headers, ":path")
	if i := strings.Index(path, "?"); i >= 0 {
		path = path[:i]
	}
	isWT := method == "CONNECT" && protocol == "webtransport"
	streaming := c.app.cfg.StreamRequestBody
	if !streaming && !isWT && c.app.streamingRoutes.Load() {
		if rt := c.app.routeFor(method, h3Header(headers, ":authority"), path); rt != nil && rt.streaming {
			streaming = true
		}
	}
	if !streaming && !isWT {
		return false
	}
	st.handled = true
	st.earlyParsed = consumed
	ctx := c.buildH3Ctx(headers)
	if isWT {
		sess := c.newWebTransportSession(st)
		ctx.SetExt("webtransport.session", sess)
		ctx.protocol = "webtransport"
		go func() {
			c.app.dispatch(ctx)
			if ctx.status == 0 {
				ctx.status = 200
			}
			c.respondH3(ctx, st)
		}()
		return true
	}
	cr := newChanReader()
	st.earlyBody = cr
	ctx.bodyReader = cr
	ctx.body = nil
	for _, d := range data {
		cr.Write(d)
	}
	go func() {
		c.app.dispatch(ctx)
		c.respondH3(ctx, st)
	}()
	return true
}

// feedEarlyData forwards newly arrived DATA frames to the handler.
func (c *quicConnState) feedEarlyData(st *h3Stream) {
	if st.earlyParsed > len(st.buf) {
		return
	}
	_, data, consumed := c.parseH3Frames(st, st.buf[st.earlyParsed:])
	st.earlyParsed += consumed
	for _, d := range data {
		st.earlyBody.Write(d)
	}
}

func (c *quicConnState) newWebTransportSession(st *h3Stream) *WebTransportSession {
	sess := NewWebTransportSession()
	c.app.CountEvent("webtransport_sessions", 1)
	sess.conn, sess.id = c, st.id
	quarterID := st.id / 4
	sess.sendFn = func(payload []byte) error {
		data := AppendQUICVarint(nil, quarterID)
		data = append(data, payload...)
		c.mu.Lock()
		defer c.mu.Unlock()
		frames := EncodeQUICFrame(nil, QUICFrame{Type: 0x31, Data: data})
		c.sendPacket(spaceApp, frames)
		c.flushQueue()
		return nil
	}
	c.wtMu.Lock()
	if c.wtSessions == nil {
		c.wtSessions = map[uint64]*WebTransportSession{}
	}
	c.wtSessions[st.id] = sess
	c.wtMu.Unlock()
	return sess
}

// routeWebTransportDatagram delivers a DATAGRAM frame payload to
// the WebTransport session named by its quarter-stream-id prefix.
func (c *quicConnState) routeWebTransportDatagram(data []byte) bool {
	qid, n, err := ReadQUICVarint(data)
	if err != nil {
		return false
	}
	c.wtMu.Lock()
	sess := c.wtSessions[qid*4]
	c.wtMu.Unlock()
	if sess == nil {
		return false
	}
	sess.deliverDatagram(data[n:])
	return true
}

// looksLikeWTBidi reports whether a client bidi stream starts with the
// WEBTRANSPORT_STREAM signal (0x41) rather than an HTTP/3 frame.
func (c *quicConnState) looksLikeWTBidi(st *h3Stream) bool {
	if st.id%4 != 0 || len(st.buf) == 0 {
		return false
	}
	typ, _, err := ReadQUICVarint(st.buf)
	return err == nil && typ == wtStreamBidi
}

// endWTSessionIfClosed ends a WebTransport session when its CONNECT stream
// is finished by the client.
func (c *quicConnState) endWTSessionIfClosed(st *h3Stream) bool {
	if !st.fin {
		return false
	}
	c.wtMu.Lock()
	sess := c.wtSessions[st.id]
	c.wtMu.Unlock()
	if sess == nil {
		return false
	}
	sess.Close()
	return true
}

// h3EarlySafe is retained for the buffered H3 path (http3.go
// handleRequest), which does not yet consult the per-route policy.
// Kavach: method alone never makes early data safe (a GET can mutate,
// and auth-dependent GETs replay credentials), so this now fails
// closed — buffered early requests always get 425 until that path is
// switched to App.earlyDataAllowed (one-line integrator change; the
// streaming/early-dispatch path above already uses it).
func h3EarlySafe(method string) bool {
	return false
}

// respondTooEarly answers 425; a conforming client retries after the handshake.
func (c *quicConnState) respondTooEarly(st *h3Stream) {
	c.app.CountEvent("http3_too_early_rejected", 1)
	hdr := EncodeQPACKHeaders([][2]string{{":status", "425"}, {"content-length", "0"}})
	c.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: st.id, Data: EncodeH3Frame(nil, H3FrameHeaders, hdr), Fin: true,
	}))
}
