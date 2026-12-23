//go:build !vayu_lite

package vayu

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// dialH3 completes a QUIC+TLS handshake against app's HTTP/3 listener and
// sends the HTTP/3 control stream, returning the in-repo test client.
func dialH3(t *testing.T, app *App) *testQUICClient {
	t.Helper()
	if err := app.StartHTTP3TLS("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })
	serverAddr, _ := net.ResolveUDPAddr("udp", app.Addr())
	udp, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	cl := &testQUICClient{t: t, udp: udp, dcid: make([]byte, 8), scid: make([]byte, 8)}
	rand.Read(cl.dcid)
	rand.Read(cl.scid)
	for i := range cl.pnLargest {
		cl.pnLargest[i] = -1
	}
	cs, ss, _ := QUICInitialSecrets(cl.dcid)
	cl.writeKeys[spaceInitial], _ = deriveKeys(cs, 0x1301)
	cl.readKeys[spaceInitial], _ = deriveKeys(ss, 0x1301)
	var tp []byte
	param := func(id uint64, v []byte) {
		tp = AppendQUICVarint(tp, id)
		tp = AppendQUICVarint(tp, uint64(len(v)))
		tp = append(tp, v...)
	}
	pv := func(id, v uint64) { param(id, AppendQUICVarint(nil, v)) }
	pv(0x01, 30000)
	pv(0x03, 65527)
	pv(0x04, 1048576)
	pv(0x05, 262144)
	pv(0x06, 262144)
	pv(0x07, 262144)
	pv(0x08, 100)
	pv(0x09, 100)
	param(0x0f, cl.scid)
	cl.tlsConn = tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, ServerName: "localhost",
	}})
	cl.tlsConn.SetTransportParameters(tp)
	if err := cl.tlsConn.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	cl.drainTLS()
	cl.pump(func() bool { return cl.hsDone }, 10*time.Second)
	if !cl.hsDone {
		t.Fatal("QUIC handshake did not complete")
	}
	var settings []byte
	for _, kv := range [][2]uint64{{0x01, 0}, {0x07, 0}, {0x08, 1}, {0x33, 1}} {
		settings = AppendQUICVarint(AppendQUICVarint(settings, kv[0]), kv[1])
	}
	ctrl := EncodeH3Frame(AppendQUICVarint(nil, 0x00), H3FrameSettings, settings)
	cl.stream(2, 0, ctrl, false)
	return cl
}

func (cl *testQUICClient) stream(id, off uint64, data []byte, fin bool) {
	cl.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{Type: QUICFrameStreamBase, StreamID: id, Offset: off, Data: data, Fin: fin}))
}

// pump processes server datagrams until cond is true or d elapses.
func (cl *testQUICClient) pump(cond func() bool, d time.Duration) {
	buf := make([]byte, 65535)
	end := time.Now().Add(d)
	for !cond() && time.Now().Before(end) {
		_ = cl.udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := cl.udp.Read(buf)
		if err != nil {
			continue
		}
		cl.processDatagram(append([]byte{}, buf[:n]...))
	}
}

func wtPrefix(kind, session uint64) []byte {
	return AppendQUICVarint(AppendQUICVarint(nil, kind), session)
}

func TestWebTransportStreamsEndToEnd(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	type result struct {
		uniData, srvBidiReply string
		err                   error
	}
	resCh := make(chan result, 1)
	done := make(chan struct{})
	sessCh := make(chan *WebTransportSession, 1)
	app.Connect("/wt", func(c Ctx) error {
		sess := c.Ext("webtransport.session").(*WebTransportSession)
		var r result
		defer func() { resCh <- r; close(done) }()
		if err := sess.Accept(); err != nil {
			r.err = err
			return nil
		}
		sessCh <- sess
		// Server-opened streams.
		us, err := sess.OpenUniStream()
		if err != nil {
			r.err = err
			return nil
		}
		us.Write([]byte("hello-uni"))
		us.Close()
		bs, err := sess.OpenStream()
		if err != nil {
			r.err = err
			return nil
		}
		bs.Write([]byte("srv-bidi"))
		bs.Close()
		// Echo the first client bidi stream in upper case.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		in, err := sess.AcceptStream(ctx)
		if err != nil {
			r.err = err
			return nil
		}
		data, _ := io.ReadAll(in)
		in.Write(bytes.ToUpper(data))
		in.Close()
		// Read a client unidirectional stream and the reply on our bidi stream.
		cu, err := sess.AcceptUniStream(ctx)
		if err != nil {
			r.err = err
			return nil
		}
		b, _ := io.ReadAll(cu)
		r.uniData = string(b)
		rb, _ := io.ReadAll(bs)
		r.srvBidiReply = string(rb)
		<-sess.Done()
		return nil
	})
	cl := dialH3(t, app)

	// CONNECT :protocol=webtransport on stream 0, left open.
	hdr := EncodeQPACKHeaders([][2]string{
		{":method", "CONNECT"}, {":protocol", "webtransport"}, {":scheme", "https"},
		{":path", "/wt"}, {":authority", "localhost"},
	})
	connect := EncodeH3Frame(nil, H3FrameHeaders, hdr)
	cl.stream(0, 0, connect, false)
	cl.pump(func() bool { return len(cl.streams[0]) > 0 }, 5*time.Second)
	ft, payload, _, err := DecodeH3Frame(cl.streams[0])
	if err != nil || ft != H3FrameHeaders {
		t.Fatalf("no 200 response on the CONNECT stream: %v %v", ft, err)
	}
	if h, _ := DecodeQPACKHeaders(payload); len(h) == 0 || h[0] != [2]string{":status", "200"} {
		t.Fatalf("CONNECT response: %v", h)
	}

	// A QUIC DATAGRAM (quarter-stream-id 0 + payload) reaches the session on a live connection.
	sess := <-sessCh
	cl.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{Type: 0x31, Data: append(AppendQUICVarint(nil, 0), "dgram-1"...)}))
	cl.pump(func() bool { return len(sess.Datagrams()) > 0 }, 3*time.Second)
	if dg := sess.Datagrams(); len(dg) != 1 || string(dg[0]) != "dgram-1" {
		t.Errorf("datagram over a live connection: %q", dg)
	}

	// Client bidi stream 4: echoed upper-case by the handler.
	cl.stream(4, 0, append(wtPrefix(wtStreamBidi, 0), "ping"...), true)
	// Client uni stream 6.
	cl.stream(6, 0, append(wtPrefix(wtStreamUni, 0), "unidata"...), true)
	cl.pump(func() bool { return cl.fins[4] && cl.fins[15] && cl.fins[1] }, 5*time.Second)

	if got := string(cl.streams[4]); got != "PING" {
		t.Errorf("echo on client bidi stream: %q", got)
	}
	if got := cl.streams[15]; !bytes.Equal(got, append(wtPrefix(wtStreamUni, 0), "hello-uni"...)) || !cl.fins[15] {
		t.Errorf("server uni stream: %q fin=%v", got, cl.fins[15])
	}
	if got := cl.streams[1]; !bytes.Equal(got, append(wtPrefix(wtStreamBidi, 0), "srv-bidi"...)) {
		t.Errorf("server bidi stream: %q", got)
	}
	// Reply on the server-opened bidi stream, then end the session.
	cl.stream(1, 0, []byte("client-reply"), true)
	cl.pump(func() bool { return false }, 300*time.Millisecond)
	cl.stream(0, uint64(len(connect)), nil, true)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never saw the session end")
	}
	r := <-resCh
	if r.err != nil {
		t.Fatalf("handler error: %v", r.err)
	}
	if r.uniData != "unidata" {
		t.Errorf("client uni stream data: %q", r.uniData)
	}
	if r.srvBidiReply != "client-reply" {
		t.Errorf("reply on server-opened bidi stream: %q", r.srvBidiReply)
	}
}

func TestWebTransportStreamLimitsAndUnbound(t *testing.T) {
	if _, err := NewWebTransportSession().OpenStream(); err != ErrWTNotBound {
		t.Fatalf("unbound session: %v", err)
	}
	// Receive buffer overflow aborts the stream instead of growing without bound.
	s := newWTStream(NewWebTransportSession(), 4, true, true)
	s.feed(bytes.Repeat([]byte("x"), wtMaxStreamBuffer), false)
	s.feed([]byte("y"), false)
	if _, err := s.Read(make([]byte, 10)); err != errWTOverflow {
		t.Fatalf("expected overflow error, got %v", err)
	}
	// FIN delivers EOF after buffered data.
	s2 := newWTStream(NewWebTransportSession(), 8, true, false)
	s2.feed([]byte("abc"), true)
	b, err := io.ReadAll(s2)
	if err != nil || string(b) != "abc" {
		t.Fatalf("read after fin: %q %v", b, err)
	}
	if _, err := s2.Write([]byte("x")); err == nil {
		t.Fatal("write on read-only stream must fail")
	}
	// Server-opened stream budget.
	c := &quicConnState{wtServerStreams: wtMaxServerStreams, streams: map[uint64]*h3Stream{}}
	sess := NewWebTransportSession()
	sess.conn, sess.accepted = c, true
	if _, err := sess.OpenStream(); err != ErrWTStreamLimit {
		t.Fatalf("stream limit: %v", err)
	}
	_ = strings.Repeat
}

// An off-path attacker who knows (or sniffs) the connection ID can send a
// forged short-header packet from another address. It must not move the
// connection: the packet never authenticates, so responses keep flowing to
// the real client.
func TestQUICSpoofedPacketDoesNotMigrate(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Get("/", func(c Ctx) error { return c.SendString("still-here") })
	cl := dialH3(t, app)
	attacker, err := net.DialUDP("udp", nil, cl.udp.RemoteAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	forged := append([]byte{0x40}, cl.dcid...) // short header, server SCID
	forged = append(forged, make([]byte, 40)...)
	rand.Read(forged[9:])
	for i := 0; i < 5; i++ {
		attacker.Write(forged)
	}
	time.Sleep(100 * time.Millisecond)
	hdr := EncodeQPACKHeaders([][2]string{{":method", "GET"}, {":path", "/"}, {":scheme", "https"}, {":authority", "localhost"}})
	cl.stream(0, 0, EncodeH3Frame(nil, H3FrameHeaders, hdr), true)
	cl.pump(func() bool { return cl.respFin }, 5*time.Second)
	if !cl.respFin || !bytes.Contains(cl.respData, []byte("still-here")) {
		t.Fatalf("connection was disturbed by a forged packet: fin=%v data=%q", cl.respFin, cl.respData)
	}
	attacker.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := attacker.Read(make([]byte, 2000)); err == nil {
		t.Fatalf("server sent %d bytes to the spoofing address", n)
	}
}

func TestQUICUndersizedInitialIgnored(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	if err := app.StartHTTP3TLS("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Shutdown(context.Background()) })
	addr, _ := net.ResolveUDPAddr("udp", app.Addr())
	udp, _ := net.DialUDP("udp", nil, addr)
	defer udp.Close()
	// Long-header Initial, version 1, 100 bytes total (< 1200).
	pkt := []byte{0xc0, 0, 0, 0, 1, 8}
	pkt = append(pkt, make([]byte, 8)...)
	pkt = append(pkt, 8)
	pkt = append(pkt, make([]byte, 8)...)
	pkt = append(pkt, 0, 0x40|0, 70)
	pkt = append(pkt, make([]byte, 70)...)
	udp.Write(pkt)
	udp.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := udp.Read(make([]byte, 2000)); err == nil {
		t.Fatalf("undersized Initial got a %d byte reply", n)
	}
}
