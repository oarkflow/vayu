//go:build !vayu_lite

package vayu

import (
	"io"
	"net"
	"testing"
	"time"
)

func h3HeadersFrame(pairs [][2]string) []byte {
	return EncodeH3Frame(nil, H3FrameHeaders, EncodeQPACKHeaders(pairs))
}

func TestH3EarlyDispatchStreamingRoute(t *testing.T) {
	app := New()
	started := make(chan struct{}, 1)
	bodyCh := make(chan string, 1)
	app.Post("/upload", func(c Ctx) error {
		started <- struct{}{} // dispatched on headers, before FIN
		b, err := io.ReadAll(c.BodyReader())
		if err != nil {
			return err
		}
		bodyCh <- string(b)
		return c.SendString("ok")
	}).Streaming()

	conn := &quicConnState{
		app: app, remote: &net.UDPAddr{IP: net.ParseIP("127.0.0.1")},
		streams: map[uint64]*h3Stream{},
	}
	st := &h3Stream{id: 0, chunks: map[uint64][]byte{}, uniType: -1}
	st.buf = h3HeadersFrame([][2]string{
		{":method", "POST"}, {":path", "/upload"}, {":authority", "x"}, {":scheme", "https"},
	})
	if !conn.tryEarlyDispatch(st) {
		t.Fatal("expected early dispatch on headers")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler not dispatched before FIN")
	}
	// DATA arrives later, then FIN.
	st.buf = append(st.buf, EncodeH3Frame(nil, H3FrameData, []byte("hello-h3"))...)
	conn.feedEarlyData(st)
	st.earlyBody.Close()
	select {
	case body := <-bodyCh:
		if body != "hello-h3" {
			t.Fatalf("body=%q", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not receive streamed body")
	}
}

func TestWebTransportDatagramRouting(t *testing.T) {
	app := New()
	sessCh := make(chan *WebTransportSession, 1)
	app.Connect("/wt", func(c Ctx) error {
		sess, _ := c.Ext("webtransport.session").(*WebTransportSession)
		sessCh <- sess
		return c.SendString("ok")
	})
	conn := &quicConnState{
		app: app, remote: &net.UDPAddr{IP: net.ParseIP("127.0.0.1")},
		streams: map[uint64]*h3Stream{},
	}
	st := &h3Stream{id: 4, chunks: map[uint64][]byte{}, uniType: -1}
	st.buf = h3HeadersFrame([][2]string{
		{":method", "CONNECT"}, {":protocol", "webtransport"},
		{":path", "/wt"}, {":authority", "x"}, {":scheme", "https"},
	})
	if !conn.tryEarlyDispatch(st) {
		t.Fatal("expected WT dispatch")
	}
	var sess *WebTransportSession
	select {
	case sess = <-sessCh:
	case <-time.After(2 * time.Second):
		t.Fatal("WT handler not called")
	}
	if sess == nil {
		t.Fatal("no session in ext")
	}
	// Datagram with quarter-stream-id 1 (stream 4) + payload.
	data := AppendQUICVarint(nil, 1)
	data = append(data, "ping"...)
	if !conn.routeWebTransportDatagram(data) {
		t.Fatal("datagram not routed")
	}
	dgrams := sess.Datagrams()
	if len(dgrams) != 1 || string(dgrams[0]) != "ping" {
		t.Fatalf("datagrams=%q", dgrams)
	}
}
