//go:build !vayu_lite

package vayu

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestQUICVarint(t *testing.T) {
	cases := []uint64{0, 37, 63, 64, 15293, 16383, 16384, 494878333, 151288809941952652}
	for _, v := range cases {
		enc := AppendQUICVarint(nil, v)
		got, n, err := ReadQUICVarint(enc)
		if err != nil || got != v || n != len(enc) {
			t.Fatalf("varint %d: got %d n=%d err=%v", v, got, n, err)
		}
	}
	// RFC 9000 §16 examples.
	if enc := AppendQUICVarint(nil, 37); !bytes.Equal(enc, []byte{0x25}) {
		t.Fatalf("varint 37 encoding: %x", enc)
	}
	if enc := AppendQUICVarint(nil, 15293); !bytes.Equal(enc, []byte{0x7b, 0xbd}) {
		t.Fatalf("varint 15293 encoding: %x", enc)
	}
}

func TestQUICInitialKeysRFC9001(t *testing.T) {
	// RFC 9001 Appendix A.1 test vector.
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	client, _, err := QUICInitialSecrets(dcid)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := DeriveQUICPacketKeys(client)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(keys.Key) != "1f369613dd76d5467730efcbe3b1a22d" {
		t.Fatalf("initial key mismatch: %x", keys.Key)
	}
	if hex.EncodeToString(keys.IV) != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("initial iv mismatch: %x", keys.IV)
	}
	if hex.EncodeToString(keys.HP) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatalf("initial hp mismatch: %x", keys.HP)
	}
	// Seal/open roundtrip.
	header := []byte{0xc0, 0x00, 0x00, 0x00, 0x01}
	ct, err := keys.SealQUICPacket(2, header, []byte("hello quic"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := keys.OpenQUICPacket(2, header, ct)
	if err != nil || string(pt) != "hello quic" {
		t.Fatalf("seal/open: %q %v", pt, err)
	}
	if _, err := keys.OpenQUICPacket(3, header, ct); err == nil {
		t.Fatal("wrong packet number must fail AEAD")
	}
}

func TestQUICFramesAndHeaders(t *testing.T) {
	// Long header: Initial, version 1, DCID 8 bytes, SCID 0, token 0, length.
	pkt := []byte{0xc0, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0, 0, 0x40, 0x10}
	h, err := ParseQUICLongHeader(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if h.Type != 0 || h.Version != 1 || len(h.DCID) != 8 || h.Length != 16 {
		t.Fatalf("long header: %+v", h)
	}
	// Frames roundtrip.
	var buf []byte
	buf = EncodeQUICFrame(buf, QUICFrame{Type: QUICFramePing})
	buf = EncodeQUICFrame(buf, QUICFrame{Type: QUICFrameCrypto, Offset: 0, Data: []byte("tls-hello")})
	buf = EncodeQUICFrame(buf, QUICFrame{Type: QUICFrameStreamBase, StreamID: 4, Offset: 0, Data: []byte("h3 data"), Fin: true})
	buf = EncodeQUICFrame(buf, QUICFrame{Type: QUICFrameMaxData, Max: 1048576})
	frames, err := DecodeQUICFrames(buf)
	if err != nil || len(frames) != 4 {
		t.Fatalf("frames: %v %v", frames, err)
	}
	if string(frames[1].Data) != "tls-hello" || string(frames[2].Data) != "h3 data" ||
		!frames[2].Fin || frames[2].StreamID != 4 || frames[3].Max != 1048576 {
		t.Fatalf("frame contents: %+v", frames)
	}
	// HTTP/3 frame roundtrip.
	h3 := EncodeH3Frame(nil, H3FrameHeaders, []byte{0x00, 0x00, 0xd1})
	ft, payload, used, err := DecodeH3Frame(h3)
	if err != nil || ft != H3FrameHeaders || used != len(h3) || len(payload) != 3 {
		t.Fatalf("h3 frame: %d %v %d %v", ft, payload, used, err)
	}
}

func TestQPACKRoundtrip(t *testing.T) {
	headers := [][2]string{
		{":method", "GET"},
		{":path", "/index.html"},
		{":scheme", "https"},
		{"content-type", "application/json"},
		{"x-custom-header", "custom-value"},
		{"user-agent", "vayu-test/1.0"},
	}
	enc := EncodeQPACKHeaders(headers)
	dec, err := DecodeQPACKHeaders(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(dec) != len(headers) {
		t.Fatalf("qpack count: %v", dec)
	}
	for i := range headers {
		if dec[i] != headers[i] {
			t.Fatalf("qpack[%d]: got %v want %v", i, dec[i], headers[i])
		}
	}
	// :method GET must encode as a single indexed byte 0xd1 (index 17).
	enc = EncodeQPACKHeaders([][2]string{{":method", "GET"}})
	if !bytes.Equal(enc, []byte{0x00, 0x00, 0xd1}) {
		t.Fatalf("qpack indexed encoding: %x", enc)
	}
}

func TestCertManagerRenewal(t *testing.T) {
	cert := selfSignedCert(t) // expires in 1 hour
	renewals := 0
	cm := NewCertManager(cert, func() (tls.Certificate, error) {
		renewals++
		return selfSignedCert(t), nil
	}, 2*time.Hour) // renew when <2h remains -> due now
	if !cm.NeedsRenewal(time.Now()) {
		t.Fatal("cert expiring in 1h with 2h renew window must need renewal")
	}
	if err := cm.RenewNow(); err != nil {
		t.Fatal(err)
	}
	if renewals != 1 {
		t.Fatalf("renewals: %d", renewals)
	}
	if cm.TLSConfig().GetCertificate == nil {
		t.Fatal("TLSConfig must provide GetCertificate")
	}
	cm2 := NewCertManager(cert, func() (tls.Certificate, error) { return cert, nil },
		time.Minute)
	if cm2.NeedsRenewal(time.Now()) {
		t.Fatal("cert with 1h left and 1m window must not need renewal")
	}
}

func TestIOUringProbe(t *testing.T) {
	if err := IOUringProbe(); err != nil {
		t.Skipf("io_uring unavailable in this environment: %v", err)
	}
}

func TestEditorEdgeDrawing(t *testing.T) {
	app := New()
	app.MountAdmin("/admin")
	base := startTestApp(t, app)
	_, editor, _ := doReq(t, "GET", base+"/admin/ui", "", nil)
	for _, want := range []string{"data-handle", "addEdge", "Delete node", "Condition (optional expression)"} {
		if !strings.Contains(editor, want) {
			t.Fatalf("editor missing %q", want)
		}
	}
}
