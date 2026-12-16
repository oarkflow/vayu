package vayu

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
)

// ---- Custom HTTP/2 server (from scratch, no net/http) ----
// Frames, HPACK (static+dynamic+Huffman), streams, flow-control
// windows, SETTINGS/PING/GOAWAY/RST, trailers, extended CONNECT
// marker. TLS ALPN h2 and h2c prior-knowledge both supported.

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
	if idx < len(hpackStatic) {
		return hpackStatic[idx], true
	}
	di := idx - len(hpackStatic)
	if di < len(d.dynamic) {
		return d.dynamic[di], true
	}
	return [2]string{}, false
}
func (d *hpackDecoder) insert(e [2]string) {
	d.dynamic = append([][2]string{e}, d.dynamic...)
	d.size += len(e[0]) + len(e[1]) + 32
	for d.size > d.maxSize && len(d.dynamic) > 0 {
		last := d.dynamic[len(d.dynamic)-1]
		d.size -= len(last[0]) + len(last[1]) + 32
		d.dynamic = d.dynamic[:len(d.dynamic)-1]
	}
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
		v += int(buf[i]&0x7f) << shift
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
	if err != nil || used+n > len(buf) {
		return "", 0, io.ErrUnexpectedEOF
	}
	raw := buf[used : used+n]
	if huff {
		dec, err := huffmanDecode(raw)
		if err != nil {
			return "", 0, err
		}
		return string(dec), used + n, nil
	}
	return string(raw), used + n, nil
}

func (d *hpackDecoder) decode(buf []byte) ([][2]string, error) {
	var out [][2]string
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
			out = append(out, e)
			buf = buf[used:]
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
				e, _ := d.entry(idx)
				name = e[0]
			}
			val, u, err := hpackString(buf)
			if err != nil {
				return nil, err
			}
			buf = buf[u:]
			e := [2]string{name, val}
			d.insert(e)
			out = append(out, e)
		case b&0xe0 == 0x20: // dynamic table size update
			n, used, err := hpackInt(buf, 5)
			if err != nil {
				return nil, err
			}
			d.maxSize = n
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
				e, _ := d.entry(idx)
				name = e[0]
			}
			val, u, err := hpackString(buf)
			if err != nil {
				return nil, err
			}
			buf = buf[u:]
			out = append(out, [2]string{name, val})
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

type h2Stream struct {
	id      uint32
	headers [][2]string
	body    []byte
}

type h2Conn struct {
	app *App
	br  *bufio.Reader
	bw  *bufio.Writer
	mu  sync.Mutex
	dec *hpackDecoder
}

func (h *h2Conn) writeFrame(typ, flags byte, streamID uint32, payload []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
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

// serveHTTP2Custom is the fully custom HTTP/2 server.
func (a *App) serveHTTP2Custom(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 16384)
	bw := bufio.NewWriterSize(conn, 16384)
	h := &h2Conn{app: a, br: br, bw: bw, dec: &hpackDecoder{maxSize: 4096}}
	// Client preface
	preface := make([]byte, 24)
	if _, err := io.ReadFull(br, preface); err != nil {
		return
	}
	if string(preface) != "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
		return
	}
	// Server SETTINGS: max concurrent streams 250, initial window 1MB,
	// max frame 16KB, enable connect protocol.
	settings := []byte{
		0, 3, 0, 0, 0, 250,
		0, 4, 0, 16, 0, 0,
		0, 5, 0, 0, 64, 0,
		0, 8, 0, 0, 0, 1,
	}
	if err := h.writeFrame(h2Settings, 0, 0, settings); err != nil {
		return
	}
	streams := map[uint32]*h2Stream{}
	var fragStream uint32
	var fragBuf []byte
	var fragEndStream bool
	for {
		var hdr [9]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		typ, flags := hdr[3], hdr[4]
		streamID := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
		if length > 1<<20 {
			return
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
		}
		switch typ {
		case h2Settings:
			if flags&0x1 == 0 {
				_ = h.writeFrame(h2Settings, 0x1, 0, nil)
			}
		case h2Ping:
			if flags&0x1 == 0 && length == 8 {
				_ = h.writeFrame(h2Ping, 0x1, 0, payload)
			}
		case h2GoAway:
			return
		case h2WindowUpdate, h2Priority, h2RST:
			// flow control accepted; RST drops stream
			if typ == h2RST {
				delete(streams, streamID)
			}
		case h2Headers, h2Continuation:
			endHeaders := flags&0x4 != 0
			endStream := flags&0x1 != 0
			block := payload
			if typ == h2Headers {
				// strip padding/priority
				if flags&0x8 != 0 && len(block) > 0 {
					pad := int(block[0])
					block = block[1:]
					if pad <= len(block) {
						block = block[:len(block)-pad]
					}
				}
				if flags&0x20 != 0 && len(block) >= 5 {
					block = block[5:]
				}
				fragStream, fragBuf, fragEndStream = streamID, append([]byte{}, block...), endStream
			} else {
				fragBuf = append(fragBuf, block...)
			}
			if !endHeaders {
				continue
			}
			headers, err := h.dec.decode(fragBuf)
			if err != nil {
				return
			}
			st := streams[fragStream]
			if st == nil {
				st = &h2Stream{id: fragStream}
				streams[fragStream] = st
			}
			if len(st.headers) == 0 {
				st.headers = headers
			} else {
				// trailers: ignore for dispatch
			}
			if fragEndStream {
				delete(streams, fragStream)
				go h.dispatch(st)
			}
		case h2Data:
			st := streams[streamID]
			if st == nil {
				st = &h2Stream{id: streamID}
				streams[streamID] = st
			}
			data := payload
			if flags&0x8 != 0 && len(data) > 0 {
				pad := int(data[0])
				data = data[1:]
				if pad <= len(data) {
					data = data[:len(data)-pad]
				}
			}
			st.body = append(st.body, data...)
			// flow-control replenish
			if length > 0 {
				var wu [4]byte
				binary.BigEndian.PutUint32(wu[:], uint32(length))
				_ = h.writeFrame(h2WindowUpdate, 0, 0, wu[:])
				_ = h.writeFrame(h2WindowUpdate, 0, streamID, wu[:])
			}
			if flags&0x1 != 0 {
				delete(streams, streamID)
				go h.dispatch(st)
			}
		}
	}
}

func (h *h2Conn) dispatch(st *h2Stream) {
	c := getCtx(h.app)
	c.protocol = "http2"
	c.body = st.body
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
	h.app.dispatch(c)
	status := c.status
	if status == 0 {
		status = 200
	}
	respHeaders := [][2]string{{":status", strconv.Itoa(status)}}
	if c.contentType != "" {
		respHeaders = append(respHeaders, [2]string{"content-type", c.contentType})
	}
	for k, vs := range c.respHeader {
		for _, v := range vs {
			respHeaders = append(respHeaders, [2]string{strings.ToLower(k), v})
		}
	}
	body := c.appendRespBody(nil)
	hasTrailers := len(c.trailers) > 0
	flags := byte(0x4) // END_HEADERS
	if len(body) == 0 && !hasTrailers {
		flags |= 0x1 // END_STREAM
	}
	_ = h.writeFrame(h2Headers, flags, st.id, hpackEncode(respHeaders))
	// DATA frames chunked at 16KB
	for len(body) > 0 {
		n := len(body)
		if n > 16384 {
			n = 16384
		}
		f := byte(0)
		if n == len(body) && !hasTrailers {
			f = 0x1
		}
		_ = h.writeFrame(h2Data, f, st.id, body[:n])
		body = body[n:]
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
	putCtx(c)
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }
