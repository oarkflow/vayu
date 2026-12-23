package vayu

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Raw-frame HTTP/2 tests for the v5.8.1 audit fixes: outbound flow
// control, body/header limits, stream-state and HPACK validation.

func h2TestServer(t *testing.T, cfg Config, register func(*App)) string {
	t.Helper()
	cfg.Reactor = "goroutine"
	cfg.DisableStartupMessage = true
	app := New(cfg)
	register(app)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go app.serveConn(conn, false)
		}
	}()
	return ln.Addr().String()
}

type h2RawClient struct {
	t    *testing.T
	conn net.Conn
}

func h2Dial(t *testing.T, addr string) *h2RawClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &h2RawClient{t: t, conn: conn}
	// Client preface + empty SETTINGS (defaults: 65535 windows).
	c.writeRaw([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	c.writeFrame(h2Settings, 0, 0, nil)
	return c
}

func (c *h2RawClient) writeRaw(b []byte) {
	c.t.Helper()
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.conn.Write(b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *h2RawClient) writeFrame(typ, flags byte, streamID uint32, payload []byte) {
	c.t.Helper()
	var hdr [9]byte
	hdr[0] = byte(len(payload) >> 16)
	hdr[1] = byte(len(payload) >> 8)
	hdr[2] = byte(len(payload))
	hdr[3] = typ
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:], streamID)
	c.writeRaw(append(hdr[:], payload...))
}

type h2Frame struct {
	typ, flags byte
	streamID   uint32
	payload    []byte
}

func (c *h2RawClient) readFrame(timeout time.Duration) (h2Frame, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	var hdr [9]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return h2Frame{}, err
	}
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		return h2Frame{}, err
	}
	return h2Frame{hdr[3], hdr[4], binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff, payload}, nil
}

// readUntil collects frames until pred matches or the deadline passes.
func (c *h2RawClient) readUntil(timeout time.Duration, pred func(h2Frame) bool) []h2Frame {
	c.t.Helper()
	var frames []h2Frame
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f, err := c.readFrame(time.Until(deadline))
		if err != nil {
			break
		}
		frames = append(frames, f)
		if pred != nil && pred(f) {
			break
		}
	}
	return frames
}

func h2Str(s string) []byte {
	var out []byte
	if len(s) < 127 {
		out = append(out, byte(len(s)))
	} else {
		out = append(out, 127)
		n := len(s) - 127
		for n >= 128 {
			out = append(out, byte(n%128+128))
			n /= 128
		}
		out = append(out, byte(n))
	}
	return append(out, s...)
}

func h2Lit(name, val string) []byte {
	out := []byte{0x00}
	out = append(out, h2Str(name)...)
	return append(out, h2Str(val)...)
}

func h2ReqHeaders(method, path string, extra ...[2]string) []byte {
	block := h2Lit(":method", method)
	block = append(block, h2Lit(":path", path)...)
	block = append(block, h2Lit(":scheme", "http")...)
	block = append(block, h2Lit(":authority", "localhost")...)
	for _, e := range extra {
		block = append(block, h2Lit(e[0], e[1])...)
	}
	return block
}

func findFrame(frames []h2Frame, typ byte, streamID uint32) *h2Frame {
	for i := range frames {
		if frames[i].typ == typ && frames[i].streamID == streamID {
			return &frames[i]
		}
	}
	return nil
}

func frameCode(f *h2Frame) uint32 {
	if f == nil || len(f.payload) < 4 {
		return 0
	}
	if f.typ == h2GoAway {
		if len(f.payload) < 8 {
			return 0
		}
		return binary.BigEndian.Uint32(f.payload[4:])
	}
	return binary.BigEndian.Uint32(f.payload)
}

func TestHTTP2OutboundFlowControl(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Get("/big", func(c Ctx) error {
			return c.SendString(strings.Repeat("x", 200000))
		})
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x5, 1, h2ReqHeaders("GET", "/big"))

	// No WINDOW_UPDATE: server must stop at the 65535 default window.
	frames := c.readUntil(700*time.Millisecond, nil)
	data := 0
	for _, f := range frames {
		if f.typ == h2Data {
			data += len(f.payload)
			if f.flags&0x1 != 0 {
				t.Fatal("END_STREAM sent before flow-control window allowed it")
			}
		}
	}
	if data != 65535 {
		t.Fatalf("DATA before WINDOW_UPDATE = %d bytes, want exactly 65535", data)
	}

	// Open the window; the rest must arrive.
	var wu [4]byte
	binary.BigEndian.PutUint32(wu[:], 200000)
	c.writeFrame(h2WindowUpdate, 0, 0, wu[:])
	c.writeFrame(h2WindowUpdate, 0, 1, wu[:])
	frames = c.readUntil(3*time.Second, func(f h2Frame) bool {
		return f.typ == h2Data && f.flags&0x1 != 0
	})
	for _, f := range frames {
		if f.typ == h2Data {
			data += len(f.payload)
		}
	}
	if data != 200000 {
		t.Fatalf("total DATA = %d, want 200000", data)
	}
}

func TestHTTP2BodyLimit413(t *testing.T) {
	addr := h2TestServer(t, Config{MaxBodyBytes: 1024}, func(app *App) {
		app.Post("/echo", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x4, 1, h2ReqHeaders("POST", "/echo"))
	c.writeFrame(h2Data, 0, 1, bytes.Repeat([]byte("y"), 2000))
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2Headers })
	f := findFrame(frames, h2Headers, 1)
	if f == nil || !bytes.Contains(f.payload, []byte("413")) {
		t.Fatalf("expected 413 HEADERS, got %+v", frames)
	}
}

func TestHTTP2HeaderLimit431(t *testing.T) {
	addr := h2TestServer(t, Config{MaxHeaderBytes: 256}, func(app *App) {
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	block := h2ReqHeaders("GET", "/", [2]string{"x-big", strings.Repeat("v", 200)})
	c.writeFrame(h2Headers, 0x5, 1, block)
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2Headers })
	f := findFrame(frames, h2Headers, 1)
	if f == nil || !bytes.Contains(f.payload, []byte("431")) {
		t.Fatalf("expected 431 HEADERS, got %+v", frames)
	}
}

func TestHTTP2DataOnIdleStreamGoAway(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Data, 0x1, 1, []byte("hi"))
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2GoAway })
	if code := frameCode(findFrame(frames, h2GoAway, 0)); code != h2ErrProtocol {
		t.Fatalf("GOAWAY code = %d, want PROTOCOL_ERROR (%d); frames %+v", code, h2ErrProtocol, frames)
	}
}

func TestHTTP2HPACKIndexZeroGoAway(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x5, 1, []byte{0x80}) // indexed field, index 0
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2GoAway })
	if code := frameCode(findFrame(frames, h2GoAway, 0)); code != h2ErrCompression {
		t.Fatalf("GOAWAY code = %d, want COMPRESSION_ERROR (%d)", code, h2ErrCompression)
	}
}

func TestHTTP2MaxConcurrentStreamsRefused(t *testing.T) {
	release := make(chan struct{})
	addr := h2TestServer(t, Config{HTTP2MaxConcurrentStreams: 2}, func(app *App) {
		app.Get("/slow", func(c Ctx) error {
			<-release
			return c.SendString("ok")
		})
	})
	c := h2Dial(t, addr)
	for _, id := range []uint32{1, 3, 5} {
		c.writeFrame(h2Headers, 0x5, id, h2ReqHeaders("GET", "/slow"))
	}
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2RST })
	if code := frameCode(findFrame(frames, h2RST, 5)); code != h2ErrRefused {
		t.Fatalf("RST stream 5 code = %d, want REFUSED_STREAM (%d); frames %+v", code, h2ErrRefused, frames)
	}
	close(release)
}

func TestHTTP2UppercaseHeaderRST(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x5, 1, h2ReqHeaders("GET", "/", [2]string{"X-Test", "1"}))
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2RST })
	if code := frameCode(findFrame(frames, h2RST, 1)); code != h2ErrProtocol {
		t.Fatalf("RST code = %d, want PROTOCOL_ERROR (%d)", code, h2ErrProtocol)
	}
}

func TestHTTP2ContentLengthMismatchRST(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Post("/echo", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x4, 1, h2ReqHeaders("POST", "/echo", [2]string{"content-length", "5"}))
	c.writeFrame(h2Data, 0x1, 1, []byte("hi"))
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2RST })
	if code := frameCode(findFrame(frames, h2RST, 1)); code != h2ErrProtocol {
		t.Fatalf("RST code = %d, want PROTOCOL_ERROR (%d)", code, h2ErrProtocol)
	}
}

func TestHTTP2WindowUpdateOverflowRST(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Post("/echo", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x4, 1, h2ReqHeaders("POST", "/echo"))
	var wu [4]byte
	binary.BigEndian.PutUint32(wu[:], h2MaxWindow)
	c.writeFrame(h2WindowUpdate, 0, 1, wu[:])
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2RST })
	if code := frameCode(findFrame(frames, h2RST, 1)); code != h2ErrFlowControl {
		t.Fatalf("RST code = %d, want FLOW_CONTROL_ERROR (%d)", code, h2ErrFlowControl)
	}
}

func TestHTTP2HandlerPanic500AndServerSurvives(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Get("/panic", func(c Ctx) error { panic("boom") })
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	c.writeFrame(h2Headers, 0x5, 1, h2ReqHeaders("GET", "/panic"))
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool {
		return f.typ == h2Data && f.flags&0x1 != 0
	})
	f := findFrame(frames, h2Headers, 1)
	if f == nil || !bytes.Contains(f.payload, []byte("500")) {
		t.Fatalf("expected 500 HEADERS, got %+v", frames)
	}
	c.writeFrame(h2Headers, 0x5, 3, h2ReqHeaders("GET", "/"))
	frames = c.readUntil(2*time.Second, func(f h2Frame) bool {
		return f.typ == h2Data && f.streamID == 3 && f.flags&0x1 != 0
	})
	f = findFrame(frames, h2Headers, 3)
	if f == nil || !bytes.Contains(f.payload, []byte("200")) {
		t.Fatalf("expected 200 after panic, got %+v", frames)
	}
}

// h2Frames serialises frames into one buffer so a flood can be sent in a
// single write and a server hang-up mid-flood is not a test failure.
func h2Frames(frames ...[]byte) []byte { return bytes.Join(frames, nil) }

func h2Encode(typ, flags byte, streamID uint32, payload []byte) []byte {
	b := make([]byte, 9+len(payload))
	b[0], b[1], b[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	b[3], b[4] = typ, flags
	binary.BigEndian.PutUint32(b[5:], streamID)
	copy(b[9:], payload)
	return b
}

func TestHTTP2PingFloodGoAway(t *testing.T) {
	addr := h2TestServer(t, Config{HTTP2MaxControlFramesPerSec: 50}, func(app *App) {
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	var fl [][]byte
	for i := 0; i < 400; i++ {
		fl = append(fl, h2Encode(h2Ping, 0, 0, make([]byte, 8)))
	}
	_, _ = c.conn.Write(h2Frames(fl...))
	frames := c.readUntil(3*time.Second, func(f h2Frame) bool { return f.typ == h2GoAway })
	if code := frameCode(findFrame(frames, h2GoAway, 0)); code != h2ErrEnhanceYourCalm {
		t.Fatalf("GOAWAY code = %d, want ENHANCE_YOUR_CALM (%d)", code, h2ErrEnhanceYourCalm)
	}
}

func TestHTTP2RapidResetGoAway(t *testing.T) {
	var handled atomic.Int32
	addr := h2TestServer(t, Config{HTTP2MaxResetsPerSec: 30}, func(app *App) {
		app.Get("/", func(c Ctx) error { handled.Add(1); return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	rst := make([]byte, 4)
	binary.BigEndian.PutUint32(rst, 8) // CANCEL
	var fl [][]byte
	for id := uint32(1); id < 2*300; id += 2 {
		fl = append(fl, h2Encode(h2Headers, 0x5, id, h2ReqHeaders("GET", "/")), h2Encode(h2RST, 0, id, rst))
	}
	_, _ = c.conn.Write(h2Frames(fl...))
	frames := c.readUntil(3*time.Second, func(f h2Frame) bool { return f.typ == h2GoAway })
	if code := frameCode(findFrame(frames, h2GoAway, 0)); code != h2ErrEnhanceYourCalm {
		t.Fatalf("GOAWAY code = %d, want ENHANCE_YOUR_CALM (%d)", code, h2ErrEnhanceYourCalm)
	}
}

func TestHTTP2NormalControlTrafficUnaffected(t *testing.T) {
	addr := h2TestServer(t, Config{}, func(app *App) {
		app.Get("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	for i := 0; i < 20; i++ {
		c.writeFrame(h2Ping, 0, 0, make([]byte, 8))
	}
	c.writeFrame(h2Headers, 0x5, 1, h2ReqHeaders("GET", "/"))
	frames := c.readUntil(2*time.Second, func(f h2Frame) bool { return f.typ == h2Data && f.streamID == 1 })
	if findFrame(frames, h2GoAway, 0) != nil || findFrame(frames, h2Data, 1) == nil {
		t.Fatalf("normal traffic disturbed: %+v", frames)
	}
}

// MadeYouReset: malformed frames that make the *server* reset streams must be
// budgeted too, or each one frees a stream slot while its handler still runs.
func TestHTTP2MadeYouResetGoAway(t *testing.T) {
	addr := h2TestServer(t, Config{HTTP2MaxResetsPerSec: 30}, func(app *App) {
		app.Post("/", func(c Ctx) error { return c.SendString("ok") })
	})
	c := h2Dial(t, addr)
	zero := make([]byte, 4) // WINDOW_UPDATE increment 0 on a stream = stream error
	var fl [][]byte
	for id := uint32(1); id < 2*300; id += 2 {
		fl = append(fl, h2Encode(h2Headers, 0x4, id, h2ReqHeaders("POST", "/")), h2Encode(h2WindowUpdate, 0, id, zero))
	}
	_, _ = c.conn.Write(h2Frames(fl...))
	frames := c.readUntil(3*time.Second, func(f h2Frame) bool { return f.typ == h2GoAway })
	g := findFrame(frames, h2GoAway, 0)
	if g == nil || frameCode(g) != h2ErrEnhanceYourCalm {
		t.Fatalf("expected ENHANCE_YOUR_CALM GOAWAY after server-reset flood, got %+v", frames)
	}
}
