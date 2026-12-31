//go:build !vayu_lite

package vayu

import (
	"io"
	"strconv"
	"strings"
	"sync"
)

// WebSocket over HTTP/3 Extended CONNECT (RFC 9220).

type h3WSWriter struct {
	conn   *quicConnState
	stream uint64
	mu     sync.Mutex
	offset uint64
	sent   bool
}

func (w *h3WSWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var data []byte
	if !w.sent {
		w.sent = true
		headers := [][2]string{{":status", "200"}}
		data = EncodeH3Frame(data, H3FrameHeaders, EncodeQPACKHeaders(headers))
	}
	data = EncodeH3Frame(data, H3FrameData, p)
	frames := EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: w.stream,
		Offset: w.offset, Data: data,
	})
	w.offset += uint64(len(data))
	w.conn.sendPacket(spaceApp, frames)
	return len(p), nil
}

// tryStartH3WebSocket detects a CONNECT :protocol=websocket request
// whose HEADERS are complete and starts streaming dispatch.
// Returns true if the stream is (now) a WebSocket stream.
func (c *quicConnState) tryStartH3WebSocket(st *h3Stream) bool {
	if st.wsPipe != nil {
		// Feed DATA payloads to the pipe.
		buf := st.buf
		for len(buf) > 0 {
			ft, payload, used, err := DecodeH3Frame(buf)
			if err != nil {
				break
			}
			buf = buf[used:]
			if ft == H3FrameData && len(payload) > 0 {
				_, _ = st.wsPipe.Write(payload)
			}
		}
		st.buf = buf
		if st.fin {
			_ = st.wsPipe.Close()
		}
		return true
	}
	// Parse first HEADERS frame if complete.
	buf := st.buf
	ft, payload, used, err := DecodeH3Frame(buf)
	if err != nil || ft != H3FrameHeaders {
		return false
	}
	headers, err := DecodeQPACKHeaders(payload)
	if err != nil {
		return false
	}
	protocol := ""
	method := ""
	for _, h := range headers {
		if h[0] == ":protocol" {
			protocol = h[1]
		}
		if h[0] == ":method" {
			method = strings.ToUpper(h[1])
		}
	}
	if method != "CONNECT" || protocol != "websocket" {
		return false
	}
	// Start streaming dispatch.
	pr, pw := io.Pipe()
	st.wsPipe = pw
	st.handled = true
	rest := buf[used:]
	st.buf = rest
	ctx := getCtx(c.app)
	ctx.protocol = "http3"
	ctx.tlsState = c.tlsConnectionState()
	ctx.remoteIP = c.remote.IP.String()
	for _, h := range headers {
		switch h[0] {
		case ":method":
			ctx.method = strings.ToUpper(h[1])
		case ":path":
			ctx.path = h[1]
			if i := strings.Index(h[1], "?"); i >= 0 {
				ctx.path = h[1][:i]
				ctx.rawQuery = h[1][i+1:]
			}
		case ":authority":
			ctx.host = h[1]
		case ":protocol", ":scheme":
		default:
			lk := strings.ToLower(h[0])
			ctx.headers[lk] = append(ctx.headers[lk], h[1])
		}
	}
	ctx.h3wsR = pr
	ctx.h3wsW = &h3WSWriter{conn: c, stream: st.id}
	go func() {
		c.app.dispatch(ctx)
		_ = pw.Close()
	}()
	// Feed any already-buffered DATA.
	return c.tryStartH3WebSocket(st)
}

var _ = strconv.Itoa
