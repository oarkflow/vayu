//go:build !vayu_lite

package vayu

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func TestHuffmanKnownVector(t *testing.T) {
	// RFC 7541 Appendix C.3: "www.example.com" Huffman-encoded.
	enc, _ := hex.DecodeString("f1e3c2e5f23a6ba0ab90f4ff")
	dec, err := huffmanDecode(enc)
	if err != nil || string(dec) != "www.example.com" {
		t.Fatalf("huffman decode: %q %v", dec, err)
	}
	ours, ok := huffmanEncode("www.example.com")
	if !ok || !bytes.Equal(ours, enc) {
		t.Fatalf("huffman encode: %x ok=%v", ours, ok)
	}
}

func TestQUICLossRecoveryAndCongestion(t *testing.T) {
	app := New()
	c := &quicConnState{
		app: app, streams: map[uint64]*h3Stream{},
		sentPackets: map[uint64]*sentPacket{},
		cwnd:        12000, ssthresh: 1 << 30, smoothedRTT: 50 * time.Millisecond,
		clientSCID: []byte{1, 2, 3, 4}, serverSCID: []byte{5, 6, 7, 8},
	}
	secret, _, _ := QUICInitialSecrets([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	c.writeKeys[spaceApp], _ = deriveKeys(secret, 0x1301)
	frames := EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: 0, Data: []byte("hello"), Fin: true,
	})
	c.sendPacket(spaceApp, frames)
	if len(c.sentPackets) != 1 || c.bytesInFlight == 0 {
		t.Fatalf("sent tracking: %d packets, %d in flight", len(c.sentPackets), c.bytesInFlight)
	}
	// ACK it: in-flight drops, cwnd grows.
	cwndBefore := c.cwnd
	c.onAck(spaceApp, QUICFrame{Type: QUICFrameACK, Max: 0,
		AckRanges: [][2]uint64{{0, 0}}})
	if len(c.sentPackets) != 0 || c.bytesInFlight != 0 {
		t.Fatal("ACK must clear sent packet")
	}
	if c.cwnd <= cwndBefore {
		t.Fatal("cwnd must grow on ACK in slow start")
	}
	// Send another, let PTO expire: retransmit + cwnd halved.
	c.sendPacket(spaceApp, frames)
	c.sendQueue = nil
	cwndBefore = c.cwnd
	c.lossCheck(time.Now().Add(2 * time.Second))
	if c.retransmits != 1 {
		t.Fatalf("retransmits: %d", c.retransmits)
	}
	if len(c.sendQueue) != 1 {
		t.Fatalf("retransmit must queue a packet, queue=%d", len(c.sendQueue))
	}
	if c.cwnd >= cwndBefore {
		t.Fatal("cwnd must back off on loss")
	}
}

func TestQUICRetryToken(t *testing.T) {
	s := &h3Server{retrySecret: []byte("test-secret-32-bytes-long-123456")}
	remote := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 12345}
	odcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	token := s.retryToken(remote, odcid)
	got, ok := s.validateRetryToken(remote, token)
	if !ok || !bytes.Equal(got, odcid) {
		t.Fatalf("retry token validate: %v %x", ok, got)
	}
	// Wrong IP must fail.
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 12345}
	if _, ok := s.validateRetryToken(other, token); ok {
		t.Fatal("retry token must be bound to client IP")
	}
	// Tampered token must fail.
	token[len(token)-1] ^= 0xff
	if _, ok := s.validateRetryToken(remote, token); ok {
		t.Fatal("tampered retry token must fail")
	}
}

func TestACKRangeDecode(t *testing.T) {
	// ACK: largest=10, delay=0, ranges=1, first=2 (8-10), gap=1, len=1
	// -> second range largest=8-1-2=5, smallest=4 (4-5).
	var buf []byte
	buf = AppendQUICVarint(buf, QUICFrameACK)
	for _, v := range []uint64{10, 0, 1, 2, 1, 1} {
		buf = AppendQUICVarint(buf, v)
	}
	frames, err := DecodeQUICFrames(buf)
	if err != nil || len(frames) != 1 {
		t.Fatalf("ack decode: %v %v", frames, err)
	}
	r := frames[0].AckRanges
	if len(r) != 2 || r[0] != [2]uint64{8, 10} || r[1] != [2]uint64{4, 5} {
		t.Fatalf("ack ranges: %v", r)
	}
}
