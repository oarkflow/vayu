package vayu

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---- Custom HTTP/2 server (from scratch, no net/http) ----
// Frames, HPACK (static+dynamic+Huffman), streams, flow control in
// both directions, SETTINGS/PING/GOAWAY/RST, trailers, extended
// CONNECT marker. TLS ALPN h2 and h2c prior-knowledge both supported.
// v5.8.1 audit: the v5.8 server ignored client flow-control windows
// (sent a 200KB response on a 64KB window), MaxBodyBytes /
// MaxHeaderBytes, stream-state rules and all deadlines. Fixed here.

var hpackStatic = [][2]string{
	{},
	{":authority", ""}, {":method", "GET"}, {":method", "POST"},
	{":path", "/"}, {":path", "/index.html"}, {":scheme", "http"},
	{":scheme", "https"}, {":status", "200"}, {":status", "204"},
	{":status", "206"}, {":status", "304"}, {":status", "400"},
	{":status", "404"}, {":status", "500"}, {"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"}, {"accept-language", ""},
	{"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
	{"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
	{"content-disposition", ""}, {"content-encoding", ""},
	{"content-language", ""}, {"content-length", ""}, {"content-location", ""},
	{"content-range", ""}, {"content-type", ""}, {"cookie", ""}, {"date", ""},
	{"etag", ""}, {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""},
	{"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""},
	{"if-range", ""}, {"if-unmodified-since", ""}, {"last-modified", ""},
	{"link", ""}, {"location", ""}, {"max-forwards", ""},
	{"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""},
	{"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""},
	{"set-cookie", ""}, {"strict-transport-security", ""},
	{"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""}, {"via", ""},
	{"www-authenticate", ""},
}

type hpackDecoder struct {
	dynamic [][2]string
	size    int
	maxSize int
}

func (d *hpackDecoder) entry(idx int) ([2]string, bool) {
	if idx <= 0 {
		return [2]string{}, false
	}
	if idx < len(hpackStatic) {
		return hpackStatic[idx], true
	}
	di := idx - len(hpackStatic)
	if di < len(d.dynamic) {
		return d.dynamic[di], true
	}
	return [2]string{}, false
}
func (d *hpackDecoder) evict() {
	for d.size > d.maxSize && len(d.dynamic) > 0 {
		last := d.dynamic[len(d.dynamic)-1]
		d.size -= len(last[0]) + len(last[1]) + 32
		d.dynamic = d.dynamic[:len(d.dynamic)-1]
	}
}
func (d *hpackDecoder) insert(e [2]string) {
	if len(e[0])+len(e[1])+32 > d.maxSize {
		// Entry larger than the whole table: evict everything, store nothing.
		d.dynamic = d.dynamic[:0]
		d.size = 0
		return
	}
	d.dynamic = append([][2]string{e}, d.dynamic...)
	d.size += len(e[0]) + len(e[1]) + 32
	d.evict()
}

func hpackInt(buf []byte, prefixBits uint) (int, int, error) {
	if len(buf) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	mask := byte((1 << prefixBits) - 1)
	v := int(buf[0] & mask)
	if v < int(mask) {
		return v, 1, nil
	}
	shift := uint(0)
	i := 1
	for {
		if i >= len(buf) {
			return 0, 0, io.ErrUnexpectedEOF
		}
		if shift > 28 {
			return 0, 0, Err(400, "hpack integer overflow")
		}
		v += int(buf[i]&0x7f) << shift
		if v > 1<<30 {
			return 0, 0, Err(400, "hpack integer overflow")
		}
		shift += 7
		i++
		if buf[i-1]&0x80 == 0 {
			break
		}
	}
	return v, i, nil
}
func hpackString(buf []byte) (string, int, error) {
	if len(buf) == 0 {
		return "", 0, io.ErrUnexpectedEOF
	}
	huff := buf[0]&0x80 != 0
	n, used, err := hpackInt(buf, 7)
	if err != nil || n < 0 || used+n > len(buf) {
		return "", 0, io.ErrUnexpectedEOF
	}
	raw := buf[used : used+n]
	if huff {
		dec, err := huffmanDecode(raw)
		if err != nil {
			return "", 0, err
		}
		if len(dec) > 256<<10 {
			return "", 0, Err(400, "hpack string too large")
		}
		return string(dec), used + n, nil
	}
	return string(raw), used + n, nil
}

// decode decodes one header block. limit caps the decoded header-list
// size (name+value+32 per field) so indexed references cannot expand a
// small block into unbounded memory; exceeding it is a compression error.
func (d *hpackDecoder) decode(buf []byte, limit int) ([][2]string, error) {
	var out [][2]string
	decoded := 0
	add := func(e [2]string) error {
		decoded += len(e[0]) + len(e[1]) + 32
		if decoded > limit {
			return Err(431, "header list too large")
		}
		out = append(out, e)
		return nil
	}
	seenField := false
	for len(buf) > 0 {
		b := buf[0]
		switch {
		case b&0x80 != 0: // indexed
			idx, used, err := hpackInt(buf, 7)
			if err != nil {
				return nil, err
			}
			e, ok := d.entry(idx)
			if !ok {
				return nil, Err(400, "hpack index out of range")
			}
			if err := add(e); err != nil {
				return nil, err
			}
			buf = buf[used:]
			seenField = true
		case b&0xc0 == 0x40: // literal incremental indexing
			idx, used, err := hpackInt(buf, 6)
			if err != nil {
				return nil, err
			}
			buf = buf[used:]
			var name string
			if idx == 0 {
				s, u, err := hpackString(buf)
				if err != nil {
					return nil, err
				}
				name, buf = s, buf[u:]
			} else {
				e, ok := d.entry(idx)
				if !ok {
					return nil, Err(400, "hpack index out of range")
				}
				name = e[0]
			}
			val, u, err := hpackString(buf)
			if err != nil {
				return nil, err
			}
			buf = buf[u:]
			e := [2]string{name, val}
			d.insert(e)
			if err := add(e); err != nil {
				return nil, err
			}
			seenField = true
		case b&0xe0 == 0x20: // dynamic table size update
			if seenField {
				return nil, Err(400, "hpack table size update not at block start")
			}
			n, used, err := hpackInt(buf, 5)
			if err != nil {
				return nil, err
			}
			if n > 4096 { // we never advertise a larger table
				return nil, Err(400, "hpack table size exceeds advertised limit")
			}
			d.maxSize = n
			d.evict()
			buf = buf[used:]
		default: // literal without/never indexing
			idx, used, err := hpackInt(buf, 4)
			if err != nil {
				return nil, err
			}
			buf = buf[used:]
			var name string
			if idx == 0 {
				s, u, err := hpackString(buf)
				if err != nil {
					return nil, err
				}
				name, buf = s, buf[u:]
			} else {
				e, ok := d.entry(idx)
				if !ok {
					return nil, Err(400, "hpack index out of range")
				}
				name = e[0]
			}
			val, u, err := hpackString(buf)
			if err != nil {
				return nil, err
			}
			buf = buf[u:]
			if err := add([2]string{name, val}); err != nil {
				return nil, err
			}
			seenField = true
		}
	}
	return out, nil
}

// HPACK encode: literal without indexing (simple, correct).
func hpackEncode(headers [][2]string) []byte {
	var buf []byte
	writeStr := func(s string) {
		if len(s) < 127 {
			buf = append(buf, byte(len(s)))
		} else {
			buf = append(buf, 127)
			n := len(s) - 127
			for n >= 128 {
				buf = append(buf, byte(n%128+128))
				n /= 128
			}
			buf = append(buf, byte(n))
		}
		buf = append(buf, s...)
	}
	for _, h := range headers {
		buf = append(buf, 0x00)
		writeStr(h[0])
		writeStr(h[1])
	}
	return buf
}

const (
	h2Data         = 0x0
	h2Headers      = 0x1
	h2Priority     = 0x2
	h2RST          = 0x3
	h2Settings     = 0x4
	h2PushPromise  = 0x5
	h2Ping         = 0x6
	h2GoAway       = 0x7
	h2WindowUpdate = 0x8
	h2Continuation = 0x9
)

// HTTP/2 error codes (RFC 9113 §7).
const (
	h2ErrProtocol        = 0x1
	h2ErrInternal        = 0x2
	h2ErrFlowControl     = 0x3
	h2ErrStreamClosed    = 0x5
	h2ErrFrameSize       = 0x6
	h2ErrRefused         = 0x7
	h2ErrCancel          = 0x8
	h2ErrCompression     = 0x9
	h2ErrEnhanceYourCalm = 0xb
)

const (
	h2AdvertisedMaxFrame   = 16384
	h2AdvertisedWindow     = 1 << 20 // per-stream initial window we grant
	h2DefaultWindow        = 65535
	h2MaxWindow            = 1<<31 - 1
	h2DefaultMaxConcurrent = 250
)

type h2StreamState int

const (
	h2StateOpen       h2StreamState = iota // receiving headers/body
	h2StateDispatched                      // handler running / response sending
	h2StateRefused                         // final response sent, draining until END_STREAM/RST
	h2StateCancelled
)

type h2Stream struct {
	id         uint32
	headers    [][2]string
	trailers   [][2]string
	body       []byte
	bodyChan   *chanReader
	streamed   bool
	bodyTotal  int64
	state      h2StreamState
	sendWindow int64 // guarded by h2Conn.condMu
	recvWindow int64 // read-loop goroutine only
}

type h2Conn struct {
	guard   *h2FloodGuard // per-connection abuse budgets
	tripped atomic.Bool   // guard fired: stop serving this connection

	app      *App
	conn     net.Conn
	tlsState *tls.ConnectionState
	br       *bufio.Reader
	bw       *bufio.Writer
	mu       sync.Mutex // serializes frame writes
	dec      *hpackDecoder

	condMu              sync.Mutex
	cond                *sync.Cond
	closed              bool
	connSendWindow      int64
	clientInitialWindow int64
	clientMaxFrame      int

	mapMu         sync.Mutex // guards streams (read loop + dispatch cleanup)
	streams       map[uint32]*h2Stream
	highestClient uint32
	connRecvWin   int64
	lastReadDL    time.Time
	lastWriteDL   time.Time
	goAwaySent    bool
}

func (h *h2Conn) writeFrame(typ, flags byte, streamID uint32, payload []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if time.Since(h.lastWriteDL) > 5*time.Second {
		_ = h.conn.SetWriteDeadline(time.Now().Add(h.app.cfg.WriteTimeout))
		h.lastWriteDL = time.Now()
	}
	var hdr [9]byte
	hdr[0] = byte(len(payload) >> 16)
	hdr[1] = byte(len(payload) >> 8)
	hdr[2] = byte(len(payload))
	hdr[3] = typ
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:], streamID&0x7fffffff)
	if _, err := h.bw.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := h.bw.Write(payload); err != nil {
			return err
		}
	}
	return h.bw.Flush()
}

func (h *h2Conn) sendRST(streamID, code uint32) {
	// MadeYouReset (CVE-2025-8671): a client can provoke unlimited
	// server-sent resets with malformed frames, each of which frees a stream
	// slot while the handler keeps running. Budget them like client resets.
	if h.guard != nil && !h.guard.serverReset() {
		h.app.CountEvent("h2_flood_server_reset_goaway", 1)
		h.tripped.Store(true)
		h.sendGoAway(h2ErrEnhanceYourCalm)
		return
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], code)
	_ = h.writeFrame(h2RST, 0, streamID, p[:])
}

// sendGoAway reports a connection error; the caller returns right after.
func (h *h2Conn) sendGoAway(code uint32) {
	if h.goAwaySent {
		return
	}
	h.goAwaySent = true
	var p [8]byte
	binary.BigEndian.PutUint32(p[0:], h.highestClient&0x7fffffff)
	binary.BigEndian.PutUint32(p[4:], code)
	_ = h.writeFrame(h2GoAway, 0, 0, p[:])
}

func (h *h2Conn) maxConcurrent() int {
	if h.app.cfg.HTTP2MaxConcurrentStreams > 0 {
		return h.app.cfg.HTTP2MaxConcurrentStreams
	}
	return h2DefaultMaxConcurrent
}

func (h *h2Conn) getStream(id uint32) *h2Stream {
	h.mapMu.Lock()
	defer h.mapMu.Unlock()
	return h.streams[id]
}

func (h *h2Conn) deleteStream(id uint32) {
	h.mapMu.Lock()
	delete(h.streams, id)
	h.mapMu.Unlock()
}

// activeStreamsLocked requires mapMu.
func (h *h2Conn) activeStreamsLocked() int {
	n := 0
	for _, st := range h.streams {
		if st.state == h2StateOpen || st.state == h2StateDispatched {
			n++
		}
	}
	return n
}

// serveHTTP2Custom is the fully custom HTTP/2 server. It enforces the
// same limits as HTTP/1 (MaxHeaderBytes, MaxBodyBytes, idle/write
// timeouts), RFC 9113 stream-state and flow-control rules in both
// directions, and HPACK bounds, so a hostile or buggy client cannot
// make it buffer unboundedly or overrun the client's receive window.
func (a *App) serveHTTP2Custom(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 16384)
	bw := bufio.NewWriterSize(conn, 16384)
	h := &h2Conn{
		app: a, conn: conn, br: br, bw: bw,
		dec:                 &hpackDecoder{maxSize: 4096},
		connSendWindow:      h2DefaultWindow,
		clientInitialWindow: h2DefaultWindow,
		clientMaxFrame:      h2AdvertisedMaxFrame,
		streams:             map[uint32]*h2Stream{},
		connRecvWin:         h2AdvertisedWindow,
	}
	if tc, ok := conn.(*tls.Conn); ok {
		st := tc.ConnectionState()
		h.tlsState = &st
	}
	h.cond = sync.NewCond(&h.condMu)
	defer func() {
		h.condMu.Lock()
		h.closed = true
		h.cond.Broadcast()
		h.condMu.Unlock()
	}()

	_ = conn.SetReadDeadline(time.Now().Add(a.cfg.ReadTimeout))
	preface := make([]byte, 24)
	if _, err := io.ReadFull(br, preface); err != nil {
		return
	}
	if string(preface) != "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
		return
	}
	// Server SETTINGS: max concurrent streams, initial window 1MiB,
	// max frame 16KiB, max header list, enable connect protocol.
	mc := h.maxConcurrent()
	settings := []byte{
		0, 3, byte(mc >> 24), byte(mc >> 16), byte(mc >> 8), byte(mc),
		0, 4, 0, 16, 0, 0,
		0, 5, 0, 0, 64, 0,
		0, 6, byte(a.cfg.MaxHeaderBytes >> 24), byte(a.cfg.MaxHeaderBytes >> 16), byte(a.cfg.MaxHeaderBytes >> 8), byte(a.cfg.MaxHeaderBytes),
		0, 8, 0, 0, 0, 1,
	}
	if err := h.writeFrame(h2Settings, 0, 0, settings); err != nil {
		return
	}
	// Raise the connection receive window to match the stream window.
	var wu [4]byte
	binary.BigEndian.PutUint32(wu[:], h2AdvertisedWindow-h2DefaultWindow)
	if err := h.writeFrame(h2WindowUpdate, 0, 0, wu[:]); err != nil {
		return
	}

	var fragStream uint32
	var fragBuf []byte
	var fragEndStream bool
	fragPending := false
	firstFrame := true
	guard := newH2FloodGuard(&a.cfg)
	h.guard = guard

	for {
		if h.tripped.Load() {
			return
		}
		if a.isClosing() {
			h.sendGoAway(0)
			return
		}
		if time.Since(h.lastReadDL) > 5*time.Second {
			_ = conn.SetReadDeadline(time.Now().Add(a.cfg.IdleTimeout))
			h.lastReadDL = time.Now()
		}
		var hdr [9]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		typ, flags := hdr[3], hdr[4]
		streamID := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
		if length > h2AdvertisedMaxFrame {
			h.sendGoAway(h2ErrFrameSize)
			return
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
		}
		switch {
		case typ == h2Ping || typ == h2Settings || typ == h2Priority,
			typ == h2Data && length == 0 && flags&0x1 == 0:
			if !guard.control() {
				h.app.CountEvent("h2_flood_control_goaway", 1)
				h.sendGoAway(h2ErrEnhanceYourCalm)
				return
			}
		case typ == h2RST:
			if !guard.reset() {
				h.app.CountEvent("h2_flood_reset_goaway", 1)
				h.sendGoAway(h2ErrEnhanceYourCalm)
				return
			}
		}
		if firstFrame {
			firstFrame = false
			if typ != h2Settings {
				h.sendGoAway(h2ErrProtocol)
				return
			}
		}
		if fragPending && !(typ == h2Continuation && streamID == fragStream) {
			h.sendGoAway(h2ErrProtocol)
			return
		}

		switch typ {
		case h2Settings:
			if streamID != 0 {
				h.sendGoAway(h2ErrProtocol)
				return
			}
			if flags&0x1 != 0 { // ACK
				if length != 0 {
					h.sendGoAway(h2ErrFrameSize)
					return
				}
				continue
			}
			if length%6 != 0 {
				h.sendGoAway(h2ErrFrameSize)
				return
			}
			if !h.applyClientSettings(payload) {
				return // GOAWAY already sent
			}
			_ = h.writeFrame(h2Settings, 0x1, 0, nil)
		case h2Ping:
			if streamID != 0 {
				h.sendGoAway(h2ErrProtocol)
				return
			}
			if length != 8 {
				h.sendGoAway(h2ErrFrameSize)
				return
			}
			if flags&0x1 == 0 {
				_ = h.writeFrame(h2Ping, 0x1, 0, payload)
			}
		case h2GoAway:
			return
		case h2PushPromise:
			h.sendGoAway(h2ErrProtocol)
			return
		case h2Priority:
			if length != 5 {
				if streamID != 0 {
					h.sendRST(streamID, h2ErrFrameSize)
				} else {
					h.sendGoAway(h2ErrFrameSize)
					return
				}
			}
		case h2RST:
			if length != 4 {
				h.sendGoAway(h2ErrFrameSize)
				return
			}
			if streamID == 0 || streamID%2 == 0 || streamID > h.highestClient {
				h.sendGoAway(h2ErrProtocol)
				return
			}
			if st := h.getStream(streamID); st != nil {
				h.condMu.Lock()
				st.state = h2StateCancelled
				h.cond.Broadcast()
				h.condMu.Unlock()
				h.deleteStream(streamID)
			}
		case h2WindowUpdate:
			if length != 4 {
				h.sendGoAway(h2ErrFrameSize)
				return
			}
			inc := int64(binary.BigEndian.Uint32(payload) & 0x7fffffff)
			if streamID == 0 {
				if inc == 0 {
					h.sendGoAway(h2ErrProtocol)
					return
				}
				h.condMu.Lock()
				h.connSendWindow += inc
				overflow := h.connSendWindow > h2MaxWindow
				h.cond.Broadcast()
				h.condMu.Unlock()
				if overflow {
					h.sendGoAway(h2ErrFlowControl)
					return
				}
				continue
			}
			if streamID%2 == 0 || streamID > h.highestClient {
				h.sendGoAway(h2ErrProtocol)
				return
			}
			st := h.getStream(streamID)
			if st == nil {
				continue // raced with stream close; ignore
			}
			if inc == 0 {
				h.sendRST(streamID, h2ErrProtocol)
				h.cancelStream(st)
				continue
			}
			h.condMu.Lock()
			st.sendWindow += inc
			overflow := st.sendWindow > h2MaxWindow
			h.cond.Broadcast()
			h.condMu.Unlock()
			if overflow {
				h.sendRST(streamID, h2ErrFlowControl)
				h.cancelStream(st)
			}
		case h2Headers, h2Continuation:
			endHeaders := flags&0x4 != 0
			if typ == h2Headers {
				if streamID == 0 || streamID%2 == 0 {
					h.sendGoAway(h2ErrProtocol)
					return
				}
				block, ok := stripPaddingPriority(payload, flags)
				if !ok {
					h.sendGoAway(h2ErrProtocol)
					return
				}
				fragStream, fragBuf, fragEndStream = streamID, append([]byte{}, block...), flags&0x1 != 0
			} else {
				if !fragPending {
					h.sendGoAway(h2ErrProtocol)
					return
				}
				fragBuf = append(fragBuf, payload...)
			}
			// Encoded blocks are buffered up to a hard cap so the
			// block can still be HPACK-decoded (keeping dynamic-table
			// state in sync) and answered 431; beyond the cap it is
			// a connection error.
			fragLimit := a.cfg.MaxHeaderBytes * 4
			if fragLimit < 256<<10 {
				fragLimit = 256 << 10
			}
			if len(fragBuf) > fragLimit {
				h.sendGoAway(h2ErrEnhanceYourCalm)
				return
			}
			if !endHeaders {
				fragPending = true
				continue
			}
			fragPending = false
			limit := a.cfg.MaxHeaderBytes * 4
			if limit < 256<<10 {
				limit = 256 << 10
			}
			headers, err := h.dec.decode(fragBuf, limit)
			fragBuf = nil
			if err != nil {
				h.sendGoAway(h2ErrCompression)
				return
			}
			if !h.handleHeaderBlock(fragStream, headers, fragEndStream) {
				return
			}
		case h2Data:
			if streamID == 0 || streamID%2 == 0 {
				h.sendGoAway(h2ErrProtocol)
				return
			}
			if streamID > h.highestClient {
				h.sendGoAway(h2ErrProtocol) // DATA on idle stream
				return
			}
			st := h.getStream(streamID)
			if st == nil || st.state != h2StateOpen {
				h.sendRST(streamID, h2ErrStreamClosed)
				if st != nil {
					h.deleteStream(streamID)
				}
				continue
			}
			data, ok := stripPadding(payload, flags)
			if !ok {
				h.sendGoAway(h2ErrProtocol)
				return
			}
			// Inbound flow control: the whole frame, padding included.
			h.connRecvWin -= int64(length)
			st.recvWindow -= int64(length)
			if h.connRecvWin < 0 || st.recvWindow < 0 {
				h.sendGoAway(h2ErrFlowControl)
				return
			}
			st.bodyTotal += int64(len(data))
			if st.bodyTotal > a.cfg.MaxBodyBytes {
				h.respondSimple(st, 413)
				st.state = h2StateRefused
				st.body = nil
				if flags&0x1 != 0 {
					h.deleteStream(streamID)
				}
				continue
			}
			if st.bodyChan != nil {
				st.bodyChan.Write(data)
			} else {
				st.body = append(st.body, data...)
			}
			if length > 0 {
				var w [4]byte
				binary.BigEndian.PutUint32(w[:], uint32(length))
				h.connRecvWin += int64(length)
				st.recvWindow += int64(length)
				_ = h.writeFrame(h2WindowUpdate, 0, 0, w[:])
				_ = h.writeFrame(h2WindowUpdate, 0, streamID, w[:])
			}
			if flags&0x1 != 0 {
				if st.bodyChan != nil {
					st.bodyChan.Close()
					st.state = h2StateDispatched
				} else if !h.finishStream(st) {
					continue
				}
			}
		default:
			// Unknown frame types are ignored (RFC 9113 §4.1).
		}
	}
}

func (h *h2Conn) cancelStream(st *h2Stream) {
	h.condMu.Lock()
	st.state = h2StateCancelled
	h.cond.Broadcast()
	h.condMu.Unlock()
	h.deleteStream(st.id)
}

// applyClientSettings validates and applies a client SETTINGS payload.
// Returns false when a connection error was reported.
func (h *h2Conn) applyClientSettings(payload []byte) bool {
	for i := 0; i+6 <= len(payload); i += 6 {
		id := binary.BigEndian.Uint16(payload[i:])
		val := binary.BigEndian.Uint32(payload[i+2:])
		switch id {
		case 2: // ENABLE_PUSH
			if val > 1 {
				h.sendGoAway(h2ErrProtocol)
				return false
			}
		case 3: // MAX_CONCURRENT_STREAMS (client's limit on us; we don't push)
		case 4: // INITIAL_WINDOW_SIZE
			if val > h2MaxWindow {
				h.sendGoAway(h2ErrFlowControl)
				return false
			}
			h.mapMu.Lock()
			existing := make([]*h2Stream, 0, len(h.streams))
			for _, st := range h.streams {
				existing = append(existing, st)
			}
			h.mapMu.Unlock()
			h.condMu.Lock()
			delta := int64(val) - h.clientInitialWindow
			h.clientInitialWindow = int64(val)
			for _, st := range existing {
				st.sendWindow += delta
			}
			h.cond.Broadcast()
			h.condMu.Unlock()
		case 5: // MAX_FRAME_SIZE
			if val < 16384 || val > 16777215 {
				h.sendGoAway(h2ErrProtocol)
				return false
			}
			h.condMu.Lock()
			h.clientMaxFrame = int(val)
			h.condMu.Unlock()
		}
	}
	return true
}

// handleHeaderBlock processes a complete HEADERS block: a new stream,
// or trailers on an open stream. Returns false on connection error.
// h2FloodGuard bounds frame types that cost the server work or output but
// carry no useful data: PING and SETTINGS (each answered), PRIORITY, empty
// DATA frames, and client RST_STREAM (Rapid Reset, CVE-2023-44487). It is a
// fixed one-second window; legitimate clients stay far below the defaults.
type h2FloodGuard struct {
	start        time.Time
	ctl, rst     int
	srvRst       int
	mu           sync.Mutex // sendRST may run from handler goroutines
	ctlMax, rMax int
}

func newH2FloodGuard(cfg *Config) *h2FloodGuard {
	g := &h2FloodGuard{ctlMax: cfg.HTTP2MaxControlFramesPerSec, rMax: cfg.HTTP2MaxResetsPerSec}
	if g.ctlMax == 0 {
		g.ctlMax = -1 // off unless configured or Hardened
	}
	if g.rMax == 0 {
		g.rMax = -1
	}
	return g
}

func (g *h2FloodGuard) roll() {
	if now := time.Now(); now.Sub(g.start) >= time.Second {
		g.start, g.ctl, g.rst, g.srvRst = now, 0, 0, 0
	}
}

// serverReset reports whether one more server-sent RST_STREAM is within budget.
func (g *h2FloodGuard) serverReset() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rMax < 0 {
		return true
	}
	g.roll()
	g.srvRst++
	return g.srvRst <= g.rMax
}

// control reports whether one more control frame is within budget.
func (g *h2FloodGuard) control() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctlMax < 0 {
		return true
	}
	g.roll()
	g.ctl++
	return g.ctl <= g.ctlMax
}

// reset reports whether one more client RST_STREAM is within budget.
func (g *h2FloodGuard) reset() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rMax < 0 {
		return true
	}
	g.roll()
	g.rst++
	return g.rst <= g.rMax
}

func (h *h2Conn) handleHeaderBlock(streamID uint32, headers [][2]string, endStream bool) bool {
	st := h.getStream(streamID)
	if st == nil {
		if streamID <= h.highestClient {
			h.sendGoAway(h2ErrProtocol) // reused / decreasing stream id
			return false
		}
		h.highestClient = streamID
		st = &h2Stream{id: streamID, state: h2StateOpen, recvWindow: h2AdvertisedWindow}
		h.condMu.Lock()
		st.sendWindow = h.clientInitialWindow
		h.condMu.Unlock()
		h.mapMu.Lock()
		h.streams[streamID] = st
		overLimit := h.activeStreamsLocked() > h.maxConcurrent()
		h.mapMu.Unlock()
		if overLimit {
			h.sendRST(streamID, h2ErrRefused)
			h.deleteStream(streamID)
			return true
		}
		if err := validateRequestHeaders(headers); err != nil {
			h.sendRST(streamID, h2ErrProtocol)
			h.deleteStream(streamID)
			return true
		}
		if headerListSize(headers) > h.app.cfg.MaxHeaderBytes {
			h.respondSimple(st, 431)
			st.state = h2StateRefused
			if endStream {
				h.deleteStream(streamID)
			}
			return true
		}
		st.headers = headers
	} else {
		// Trailers on an existing stream.
		if st.state != h2StateOpen {
			h.sendRST(streamID, h2ErrStreamClosed)
			h.deleteStream(streamID)
			return true
		}
		if err := validateTrailerHeaders(headers); err != nil {
			h.sendRST(streamID, h2ErrProtocol)
			h.deleteStream(streamID)
			return true
		}
		st.trailers = headers // surfaced via Ctx.RequestTrailer(s) once dispatched
	}
	if endStream {
		h.finishStream(st)
	} else if h.app.cfg.StreamRequestBody && st.headers != nil && !st.streamed {
		st.streamed = true
		st.bodyChan = newChanReader()
		st.state = h2StateOpen
		go h.dispatch(st)
	}
	return true
}

// finishStream checks content-length against the received body and
// dispatches. Returns false if the stream was rejected instead.
func (h *h2Conn) finishStream(st *h2Stream) bool {
	if st.streamed {
		// Handler already dispatched on headers; END_STREAM (e.g. via
		// trailers) just ends its body reader. Re-dispatching would run
		// the handler twice and leave the first blocked forever.
		if st.bodyChan != nil {
			st.bodyChan.Close()
		}
		st.state = h2StateDispatched
		return true
	}
	for _, hdr := range st.headers {
		if hdr[0] == "content-length" {
			n, err := strconv.ParseInt(strings.TrimSpace(hdr[1]), 10, 64)
			if err != nil || n != int64(len(st.body)) {
				h.sendRST(st.id, h2ErrProtocol)
				h.deleteStream(st.id)
				return false
			}
		}
	}
	st.state = h2StateDispatched
	go h.dispatch(st)
	return true
}

func headerListSize(headers [][2]string) int {
	n := 0
	for _, hdr := range headers {
		n += len(hdr[0]) + len(hdr[1]) + 32
	}
	return n
}

var h2ConnectionHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true,
	"transfer-encoding": true, "upgrade": true, "host": false,
}

func validateRequestHeaders(headers [][2]string) error {
	seen := map[string]bool{}
	seenRegular := false
	var method, path, scheme, authority, protocol string
	for _, hdr := range headers {
		name, val := hdr[0], hdr[1]
		if name == "" {
			return Err(400, "empty header name")
		}
		if strings.HasPrefix(name, ":") {
			if seenRegular {
				return Err(400, "pseudo-header after regular header")
			}
			if seen[name] {
				return Err(400, "duplicate pseudo-header")
			}
			seen[name] = true
			switch name {
			case ":method":
				method = val
			case ":path":
				path = val
			case ":scheme":
				scheme = val
			case ":authority":
				authority = val
			case ":protocol":
				protocol = val
			default:
				return Err(400, "unknown pseudo-header")
			}
			continue
		}
		seenRegular = true
		if name != strings.ToLower(name) {
			return Err(400, "uppercase header name")
		}
		if h2ConnectionHeaders[name] {
			return Err(400, "connection-specific header")
		}
		if name == "te" && val != "trailers" {
			return Err(400, "te header other than trailers")
		}
	}
	if method == "" {
		return Err(400, "missing :method")
	}
	if method == "CONNECT" && protocol == "" {
		if authority == "" {
			return Err(400, "CONNECT missing :authority")
		}
		return nil
	}
	if path == "" || scheme == "" {
		return Err(400, "missing :path or :scheme")
	}
	return nil
}

func validateTrailerHeaders(headers [][2]string) error {
	for _, hdr := range headers {
		name := hdr[0]
		if name == "" || strings.HasPrefix(name, ":") {
			return Err(400, "pseudo-header in trailers")
		}
		if name != strings.ToLower(name) || h2ConnectionHeaders[name] {
			return Err(400, "invalid trailer header")
		}
	}
	return nil
}

func stripPadding(payload []byte, flags byte) ([]byte, bool) {
	if flags&0x8 == 0 {
		return payload, true
	}
	if len(payload) == 0 {
		return nil, false
	}
	pad := int(payload[0])
	if pad >= len(payload) {
		return nil, false
	}
	return payload[1 : len(payload)-pad], true
}

func stripPaddingPriority(payload []byte, flags byte) ([]byte, bool) {
	block, ok := stripPadding(payload, flags)
	if !ok {
		return nil, false
	}
	if flags&0x20 != 0 {
		if len(block) < 5 {
			return nil, false
		}
		block = block[5:]
	}
	return block, true
}

// respondSimple sends a bare status response with END_STREAM.
func (h *h2Conn) respondSimple(st *h2Stream, status int) {
	hdrs := [][2]string{{":status", strconv.Itoa(status)}, {"content-length", "0"}}
	_ = h.writeFrame(h2Headers, 0x4|0x1, st.id, hpackEncode(hdrs))
}

func (h *h2Conn) dispatch(st *h2Stream) {
	defer h.deleteStream(st.id)
	c := getCtx(h.app)
	defer putCtx(c)
	c.protocol = "http2"
	if h.tlsState != nil {
		c.tlsState = h.tlsState
	}
	c.body = st.body
	if len(st.trailers) > 0 && !st.streamed {
		c.reqTrailers = map[string][]string{}
		for _, t := range st.trailers {
			if !forbiddenTrailer[t[0]] {
				c.reqTrailers[t[0]] = append(c.reqTrailers[t[0]], t[1])
			}
		}
	}
	if st.bodyChan != nil {
		c.bodyReader = st.bodyChan
	}
	for _, hdr := range st.headers {
		switch hdr[0] {
		case ":method":
			c.method = internMethod(hdr[1])
		case ":path":
			if i := strings.IndexByte(hdr[1], '?'); i >= 0 {
				c.path, c.rawQuery = hdr[1][:i], hdr[1][i+1:]
			} else {
				c.path = hdr[1]
			}
		case ":authority":
			c.host = hdr[1]
			c.authority = hdr[1]
		case ":scheme":
		case ":protocol":
			c.Locals("h2_protocol", hdr[1])
		default:
			key := internHeaderKey(hdr[0])
			if !c.setCommonHeader(key, hdr[1]) {
				c.headers[key] = append(c.headers[key], hdr[1])
			}
		}
	}
	if c.path == "" {
		c.path = "/"
	}
	if c.method == "" {
		c.method = "GET"
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				for _, fn := range h.app.hooks.OnPanic {
					fn(c, r)
				}
				c.status = 500
				c.respBody = c.respBody[:0]
				c.bodyStr = ""
				c.streaming = false
				c.contentType = "text/plain; charset=utf-8"
				c.respBody = append(c.respBody, "Internal Server Error"...)
			}
		}()
		h.app.dispatch(c)
	}()
	status := c.status
	if status < 100 || status > 599 {
		status = 200
	}
	body := c.appendRespBody(nil)
	if c.method == "HEAD" || status == 204 || status == 304 || (status >= 100 && status < 200) {
		body = nil
	}
	respHeaders := [][2]string{{":status", strconv.Itoa(status)}}
	hasContentType := false
	for k, vs := range c.respHeader {
		if len(vs) > 0 && strings.EqualFold(k, "content-type") {
			hasContentType = true
		}
	}
	if c.contentType != "" && !hasContentType {
		respHeaders = append(respHeaders, [2]string{"content-type", c.contentType})
	}
	for k, vs := range c.respHeader {
		lk := strings.ToLower(k)
		if h2ConnectionHeaders[lk] || lk == "content-length" || lk == "te" {
			continue // framing is ours; a stale length would corrupt the stream
		}
		for _, v := range vs {
			if validHeaderName(lk) && validHeaderValue(v) {
				respHeaders = append(respHeaders, [2]string{lk, v})
			}
		}
	}
	hasTrailers := len(c.trailers) > 0 && len(body) >= 0 && status != 204 && status != 304
	if hasTrailers {
		respHeaders = append(respHeaders, [2]string{"trailer", trailerNames(c.trailers)})
	} else {
		respHeaders = append(respHeaders, [2]string{"content-length", strconv.Itoa(c.lenOr(len(body)))})
	}
	flags := byte(0x4) // END_HEADERS
	if len(body) == 0 && !hasTrailers {
		flags |= 0x1 // END_STREAM
	}
	if err := h.writeFrame(h2Headers, flags, st.id, hpackEncode(respHeaders)); err != nil {
		return
	}
	if !h.writeData(st, body, hasTrailers) {
		return
	}
	if hasTrailers {
		var th [][2]string
		for k, vs := range c.trailers {
			for _, v := range vs {
				th = append(th, [2]string{strings.ToLower(k), v})
			}
		}
		_ = h.writeFrame(h2Headers, 0x4|0x1, st.id, hpackEncode(th))
	}
}

func trailerNames(trailers map[string][]string) string {
	names := make([]string, 0, len(trailers))
	for k := range trailers {
		names = append(names, strings.ToLower(k))
	}
	return strings.Join(names, ", ")
}

// writeData sends body respecting the client's connection and stream
// flow-control windows and max frame size, waiting for WINDOW_UPDATE
// when the window is exhausted. Returns false if the stream or
// connection was cancelled while waiting or writing.
func (h *h2Conn) writeData(st *h2Stream, body []byte, hasTrailers bool) bool {
	for len(body) > 0 {
		h.condMu.Lock()
		for !h.closed && st.state != h2StateCancelled &&
			(h.connSendWindow <= 0 || st.sendWindow <= 0) {
			h.cond.Wait()
		}
		if h.closed || st.state == h2StateCancelled {
			h.condMu.Unlock()
			return false
		}
		n := int64(len(body))
		if n > h.connSendWindow {
			n = h.connSendWindow
		}
		if n > st.sendWindow {
			n = st.sendWindow
		}
		if n > int64(h.clientMaxFrame) {
			n = int64(h.clientMaxFrame)
		}
		h.connSendWindow -= n
		st.sendWindow -= n
		h.condMu.Unlock()

		f := byte(0)
		if int(n) == len(body) && !hasTrailers {
			f = 0x1 // END_STREAM
		}
		if err := h.writeFrame(h2Data, f, st.id, body[:n]); err != nil {
			return false
		}
		body = body[n:]
	}
	return true
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

type bufferedConn struct {
	net.Conn
	buf []byte
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if len(b.buf) > 0 {
		n := copy(p, b.buf)
		b.buf = b.buf[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}
