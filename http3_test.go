//go:build !vayu_lite

package vayu

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// Minimal QUIC client (test-only) to exercise the HTTP/3 server over
// real UDP loopback: Initial/Handshake/1-RTT packet protection, TLS
// 1.3 handshake via crypto/tls QUIC API, QPACK request, H3 response.
type testQUICClient struct {
	t          *testing.T
	udp        *net.UDPConn
	dcid       []byte // original DCID, later server SCID
	scid       []byte
	tlsConn    *tls.QUICConn
	readKeys   [3]*quicKeys
	writeKeys  [3]*quicKeys
	pnSend     [3]uint64
	pnLargest  [3]int64
	cryptoOff  [3]uint64
	cryptoSend [3]uint64
	pending    [3][]byte
	hsDone     bool
	respData   []byte
	respFin    bool
	streams    map[uint64][]byte // every server STREAM payload by id (in offset order)
	streamOff  map[uint64]uint64
	fins       map[uint64]bool
}

func (cl *testQUICClient) sendPacket(space int, frames []byte) {
	pn := cl.pnSend[space]
	cl.pnSend[space]++
	const pnLen = 4
	var header []byte
	if space == spaceApp {
		header = append(header, 0x40|(pnLen-1))
		header = append(header, cl.dcid...)
	} else {
		typ := byte(0)
		if space == spaceHandshake {
			typ = 2
		}
		header = append(header, 0xc0|typ<<4|(pnLen-1))
		header = binary.BigEndian.AppendUint32(header, 1)
		header = append(header, byte(len(cl.dcid)))
		header = append(header, cl.dcid...)
		header = append(header, byte(len(cl.scid)))
		header = append(header, cl.scid...)
		if space == spaceInitial {
			header = append(header, 0)
		}
		header = AppendQUICVarint(header, uint64(pnLen+len(frames)+16))
	}
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, uint32(pn))
	ct, err := cl.writeKeys[space].SealQUICPacket(pn, header, frames)
	if err != nil {
		cl.t.Fatal(err)
	}
	packet := append(append([]byte{}, header...), ct...)
	mask, err := cl.writeKeys[space].QUICHeaderProtectionMask(packet[pnOffset+4 : pnOffset+20])
	if err != nil {
		cl.t.Fatal(err)
	}
	if space == spaceApp {
		packet[0] ^= mask[0] & 0x1f
	} else {
		packet[0] ^= mask[0] & 0x0f
	}
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	if space == spaceInitial && len(packet) < 1200 {
		// Pad frames (PADDING) and rebuild so the datagram is >=1200.
		framesPadded := append(append([]byte{}, frames...),
			make([]byte, 1200-len(packet))...)
		cl.pnSend[space]-- // reuse pn
		cl.sendPacketPadded(space, framesPadded)
		return
	}
	if _, err := cl.udp.Write(packet); err != nil {
		cl.t.Fatal(err)
	}
}

func (cl *testQUICClient) sendPacketPadded(space int, frames []byte) {
	// Same as sendPacket but frames already padded; temporarily mark
	// by sending directly (packet will be >=1200).
	pn := cl.pnSend[space]
	cl.pnSend[space]++
	const pnLen = 4
	var header []byte
	header = append(header, 0xc0|(pnLen-1))
	header = binary.BigEndian.AppendUint32(header, 1)
	header = append(header, byte(len(cl.dcid)))
	header = append(header, cl.dcid...)
	header = append(header, byte(len(cl.scid)))
	header = append(header, cl.scid...)
	header = append(header, 0)
	header = AppendQUICVarint(header, uint64(pnLen+len(frames)+16))
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, uint32(pn))
	ct, err := cl.writeKeys[space].SealQUICPacket(pn, header, frames)
	if err != nil {
		cl.t.Fatal(err)
	}
	packet := append(append([]byte{}, header...), ct...)
	mask, _ := cl.writeKeys[space].QUICHeaderProtectionMask(packet[pnOffset+4 : pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	if _, err := cl.udp.Write(packet); err != nil {
		cl.t.Fatal(err)
	}
}

func (cl *testQUICClient) sendCrypto(space int, data []byte) {
	frames := EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameCrypto, Offset: cl.cryptoSend[space], Data: data,
	})
	cl.cryptoSend[space] += uint64(len(data))
	cl.sendPacket(space, frames)
}

func (cl *testQUICClient) drainTLS() {
	for {
		ev := cl.tlsConn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return
		case tls.QUICSetReadSecret:
			space := levelToSpace(ev.Level)
			cl.readKeys[space], _ = deriveKeys(append([]byte{}, ev.Data...), ev.Suite)
		case tls.QUICSetWriteSecret:
			space := levelToSpace(ev.Level)
			cl.writeKeys[space], _ = deriveKeys(append([]byte{}, ev.Data...), ev.Suite)
			if len(cl.pending[space]) > 0 {
				data := cl.pending[space]
				cl.pending[space] = nil
				cl.sendCrypto(space, data)
			}
		case tls.QUICWriteData:
			space := levelToSpace(ev.Level)
			data := append([]byte{}, ev.Data...)
			if cl.writeKeys[space] == nil {
				cl.pending[space] = append(cl.pending[space], data...)
			} else {
				cl.sendCrypto(space, data)
			}
		case tls.QUICHandshakeDone:
			cl.hsDone = true
		}
	}
}

func (cl *testQUICClient) processDatagram(data []byte) {
	for len(data) > 0 {
		var h *QUICLongHeader
		var pkt []byte
		if data[0]&0x80 != 0 {
			parsed, err := ParseQUICLongHeader(data)
			if err != nil {
				cl.t.Fatalf("client parse long header: %v", err)
			}
			h = parsed
			pktLen := h.HeaderLen + int(h.Length)
			pkt = data[:pktLen]
			data = data[pktLen:]
			if h.Type == 0 {
				cl.dcid = h.SCID // server SCID becomes our DCID
			}
		} else {
			pkt = data
			data = nil
		}
		cl.processPacket(pkt, h)
	}
}

func (cl *testQUICClient) processPacket(pkt []byte, h *QUICLongHeader) {
	var space, pnOffset int
	if h != nil {
		if h.Type == 0 {
			space = spaceInitial
		} else if h.Type == 2 {
			space = spaceHandshake
		} else {
			return
		}
		pnOffset = h.HeaderLen
	} else {
		space = spaceApp
		pnOffset = 1 + len(cl.scid)
	}
	keys := cl.readKeys[space]
	if keys == nil {
		cl.t.Fatalf("client: no read keys for space %d", space)
	}
	mask, err := keys.QUICHeaderProtectionMask(pkt[pnOffset+4 : pnOffset+20])
	if err != nil {
		cl.t.Fatal(err)
	}
	header := append([]byte{}, pkt[:pnOffset+4]...)
	if h != nil {
		header[0] ^= mask[0] & 0x0f
	} else {
		header[0] ^= mask[0] & 0x1f
	}
	pnLen := int(header[0]&0x03) + 1
	var truncated uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		header[pnOffset+i] = b
		truncated = truncated<<8 | uint64(b)
	}
	header = header[:pnOffset+pnLen]
	pn := reconstructPN(truncated, pnLen, cl.pnLargest[space])
	plain, err := keys.OpenQUICPacket(pn, header, pkt[pnOffset+pnLen:])
	if err != nil {
		cl.t.Fatalf("client AEAD open space %d pn %d: %v", space, pn, err)
	}
	if int64(pn) > cl.pnLargest[space] {
		cl.pnLargest[space] = int64(pn)
	}
	frames, err := DecodeQUICFrames(plain)
	if err != nil {
		cl.t.Fatalf("client frame decode: %v", err)
	}
	ackEliciting := false
	for _, f := range frames {
		switch {
		case f.Type == QUICFrameCrypto:
			ackEliciting = true
			if f.Offset == cl.cryptoOff[space] {
				cl.cryptoOff[space] += uint64(len(f.Data))
				if err := cl.tlsConn.HandleData(spaceToLevel(space), f.Data); err != nil {
					cl.t.Fatalf("client TLS HandleData space %d: %v", space, err)
				}
				cl.drainTLS()
			}
		case f.Type >= QUICFrameStreamBase && f.Type <= 0x0f:
			ackEliciting = true
			if f.StreamID == 0 {
				cl.respData = append(cl.respData, f.Data...)
				if f.Fin {
					cl.respFin = true
				}
			}
			if cl.streams == nil {
				cl.streams, cl.streamOff, cl.fins = map[uint64][]byte{}, map[uint64]uint64{}, map[uint64]bool{}
			}
			if f.Offset == cl.streamOff[f.StreamID] { // in-order data only; the test paths are lossless
				cl.streams[f.StreamID] = append(cl.streams[f.StreamID], f.Data...)
				cl.streamOff[f.StreamID] += uint64(len(f.Data))
			}
			if f.Fin {
				cl.fins[f.StreamID] = true
			}
		case f.Type == QUICFramePing:
			ackEliciting = true
		}
	}
	if ackEliciting && cl.writeKeys[space] != nil {
		ack := EncodeQUICFrame(nil, QUICFrame{
			Type: QUICFrameACK, Max: uint64(cl.pnLargest[space]), Offset: uint64(cl.pnLargest[space]),
		})
		cl.sendPacket(space, ack)
	}
}

func TestHTTP3Server(t *testing.T) {
	app := New()
	app.Get("/", func(c Ctx) error {
		cc := c.(*ctx)
		return c.JSON(Map{"hello": "http3", "protocol": cc.protocol})
	})
	app.Query("/search", func(c Ctx) error {
		cc := c.(*ctx)
		return c.JSON(Map{"method": cc.method})
	})
	cert := selfSignedCert(t)
	if err := app.StartHTTP3TLS("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	}); err != nil {
		t.Fatal(err)
	}
	serverAddr, err := net.ResolveUDPAddr("udp", app.Addr())
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	cl := &testQUICClient{t: t, udp: udp}
	cl.dcid = make([]byte, 8)
	cl.scid = make([]byte, 8)
	rand.Read(cl.dcid)
	rand.Read(cl.scid)
	for i := range cl.pnLargest {
		cl.pnLargest[i] = -1
	}
	clientSecret, serverSecret, err := QUICInitialSecrets(cl.dcid)
	if err != nil {
		t.Fatal(err)
	}
	cl.writeKeys[spaceInitial], _ = deriveKeys(clientSecret, 0x1301)
	cl.readKeys[spaceInitial], _ = deriveKeys(serverSecret, 0x1301)

	// Client transport parameters.
	var tp []byte
	param := func(id uint64, value []byte) {
		tp = AppendQUICVarint(tp, id)
		tp = AppendQUICVarint(tp, uint64(len(value)))
		tp = append(tp, value...)
	}
	paramVar := func(id, v uint64) { param(id, AppendQUICVarint(nil, v)) }
	paramVar(0x01, 30000)
	paramVar(0x03, 65527)
	paramVar(0x04, 1048576)
	paramVar(0x05, 262144)
	paramVar(0x06, 262144)
	paramVar(0x07, 262144)
	paramVar(0x08, 100)
	paramVar(0x09, 100)
	param(0x0f, cl.scid)

	cl.tlsConn = tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
		ServerName:         "localhost",
	}})
	cl.tlsConn.SetTransportParameters(tp)
	if err := cl.tlsConn.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	cl.drainTLS()

	buf := make([]byte, 65535)
	deadline := time.Now().Add(10 * time.Second)
	sentRequest := false
	for time.Now().Before(deadline) {
		_ = udp.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := udp.Read(buf)
		if err != nil {
			if cl.respFin {
				break
			}
			continue
		}
		cl.processDatagram(append([]byte{}, buf[:n]...))
		if cl.hsDone && !sentRequest {
			sentRequest = true
			// Control stream (2) with SETTINGS.
			var settings []byte
			settings = AppendQUICVarint(settings, 0x01)
			settings = AppendQUICVarint(settings, 0)
			settings = AppendQUICVarint(settings, 0x07)
			settings = AppendQUICVarint(settings, 0)
			var ctrl []byte
			ctrl = AppendQUICVarint(ctrl, 0x00)
			ctrl = EncodeH3Frame(ctrl, H3FrameSettings, settings)
			cl.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{
				Type: QUICFrameStreamBase, StreamID: 2, Data: ctrl,
			}))
			// Request stream 0: GET /
			headers := EncodeQPACKHeaders([][2]string{
				{":method", "GET"}, {":path", "/"},
				{":scheme", "https"}, {":authority", "localhost"},
				{"user-agent", "vayu-test"},
			})
			var reqData []byte
			reqData = EncodeH3Frame(reqData, H3FrameHeaders, headers)
			cl.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{
				Type: QUICFrameStreamBase, StreamID: 0, Data: reqData, Fin: true,
			}))
		}
		if cl.respFin {
			break
		}
	}
	if !cl.hsDone {
		t.Fatal("QUIC handshake did not complete")
	}
	if !cl.respFin {
		t.Fatalf("no HTTP/3 response (data %d bytes)", len(cl.respData))
	}
	// Decode H3 response frames.
	var status string
	var body []byte
	data := cl.respData
	for len(data) > 0 {
		ft, payload, used, err := DecodeH3Frame(data)
		if err != nil {
			t.Fatal(err)
		}
		data = data[used:]
		if ft == H3FrameHeaders {
			hdrs, err := DecodeQPACKHeaders(payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hdrs {
				if h[0] == ":status" {
					status = h[1]
				}
			}
		}
		if ft == H3FrameData {
			body = append(body, payload...)
		}
	}
	if status != "200" {
		t.Fatalf("h3 status: %q", status)
	}
	if !strings.Contains(string(body), `"hello":"http3"`) ||
		!strings.Contains(string(body), `"protocol":"http3"`) {
		t.Fatalf("h3 body: %s", body)
	}
}
