package dtls

// Certificate-authenticated DTLS 1.2 (RFC 6347 / RFC 5246 / RFC 5289):
//
//	TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B)
//	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   (0xC02F)
//
// with P-256 ECDHE, server certificate chain verification on the client,
// and handshake-message fragmentation/reassembly so a certificate chain
// larger than one datagram works. Client certificates (mutual DTLS) and
// DTLS 1.3 are not implemented.

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	CipherECDHE_ECDSA_AES128_GCM_SHA256 = 0xc02b
	CipherECDHE_RSA_AES128_GCM_SHA256   = 0xc02f

	sigECDSAP256SHA256 = 0x0403
	sigRSAPKCS1SHA256  = 0x0401

	groupP256 = 23

	// fragSize keeps every handshake record comfortably inside a 1280-byte
	// path MTU once the 13-byte record and 12-byte handshake headers and
	// IP/UDP headers are added.
	fragSize = 900
)

// ---- handshake fragmentation ----

// sendHandshake sends one handshake message, split into fragments when it
// does not fit a datagram. The returned value is the whole, unfragmented
// message used for the Finished transcript.
func (c *Conn) sendHandshake(epoch uint16, typ byte, seq uint16, body []byte) ([]byte, error) {
	full := marshalHandshake(typ, seq, body)
	if len(body) <= fragSize {
		return full, c.sendRecord(22, epoch, full)
	}
	for off := 0; off < len(body); off += fragSize {
		end := off + fragSize
		if end > len(body) {
			end = len(body)
		}
		frag := make([]byte, 12+end-off)
		frag[0] = typ
		put24(frag[1:], len(body))
		binary.BigEndian.PutUint16(frag[4:6], seq)
		put24(frag[6:], off)
		put24(frag[9:], end-off)
		copy(frag[12:], body[off:end])
		if err := c.sendRecord(22, epoch, frag); err != nil {
			return nil, err
		}
	}
	return full, nil
}

func put24(b []byte, v int) { b[0], b[1], b[2] = byte(v>>16), byte(v>>8), byte(v) }
func get24(b []byte) int    { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }

// maxHandshakeMsg bounds reassembly memory per message.
const maxHandshakeMsg = 64 << 10

// reassembler rebuilds fragmented handshake messages.
type reassembler struct {
	next uint16 // next message_seq expected in order
	cur  *partial
	done []handshakeMsg
}

type partial struct {
	typ    byte
	seq    uint16
	length int
	buf    []byte
	have   []bool
	count  int
}

// add feeds one handshake record body. Out-of-order or duplicate
// fragments are tolerated; completed messages are released in sequence.
func (r *reassembler) add(data []byte) error {
	for len(data) >= 12 {
		typ := data[0]
		length := get24(data[1:])
		seq := binary.BigEndian.Uint16(data[4:6])
		off, fl := get24(data[6:]), get24(data[9:])
		if length > maxHandshakeMsg || off+fl > length || 12+fl > len(data) {
			return errors.New("dtls: bad handshake fragment")
		}
		body := data[12 : 12+fl]
		data = data[12+fl:]
		if seq < r.next {
			continue // retransmitted old message
		}
		if seq != r.next {
			continue // future message: the peer retransmits the flight
		}
		if r.cur == nil || r.cur.seq != seq {
			r.cur = &partial{typ: typ, seq: seq, length: length, buf: make([]byte, length), have: make([]bool, length)}
		}
		p := r.cur
		if p.length != length || p.typ != typ {
			return errors.New("dtls: inconsistent handshake fragments")
		}
		for i := 0; i < fl; i++ {
			if !p.have[off+i] {
				p.have[off+i] = true
				p.count++
			}
		}
		copy(p.buf[off:], body)
		if p.count == p.length {
			raw := marshalHandshake(p.typ, p.seq, p.buf)
			r.done = append(r.done, handshakeMsg{typ: p.typ, msgSeq: p.seq, body: p.buf, raw: raw})
			r.cur = nil
			r.next++
		}
	}
	return nil
}

func (r *reassembler) pop() (handshakeMsg, bool) {
	if len(r.done) == 0 {
		return handshakeMsg{}, false
	}
	m := r.done[0]
	r.done = r.done[1:]
	return m, true
}

// ---- extension parsing for the cert path ----

type helloExt struct {
	groups       []uint16
	sigAlgs      []uint16
	pointFormats []byte
	hasPoints    bool
}

func parseHelloExtensions(b []byte, pos int) helloExt {
	var e helloExt
	if pos+1 > len(b) {
		return e
	}
	cmLen := int(b[pos])
	pos += 1 + cmLen
	if pos+2 > len(b) {
		return e
	}
	total := int(binary.BigEndian.Uint16(b[pos:]))
	pos += 2
	end := pos + total
	if end > len(b) {
		end = len(b)
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(b[pos:])
		l := int(binary.BigEndian.Uint16(b[pos+2:]))
		pos += 4
		if pos+l > end {
			break
		}
		d := b[pos : pos+l]
		pos += l
		switch typ {
		case 0x000a: // supported_groups
			if len(d) >= 2 {
				for i := 2; i+1 < len(d); i += 2 {
					e.groups = append(e.groups, binary.BigEndian.Uint16(d[i:]))
				}
			}
		case 0x000d: // signature_algorithms
			if len(d) >= 2 {
				for i := 2; i+1 < len(d); i += 2 {
					e.sigAlgs = append(e.sigAlgs, binary.BigEndian.Uint16(d[i:]))
				}
			}
		case 0x000b: // ec_point_formats
			e.hasPoints = true
			if len(d) >= 1 {
				e.pointFormats = append(e.pointFormats, d[1:]...)
			}
		}
	}
	return e
}

func hasU16(list []uint16, v uint16) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---- key schedule ----

func deriveFromPremaster(pre, clientRandom, serverRandom []byte, keyLen int) keys {
	seed := append(append([]byte{}, clientRandom...), serverRandom...)
	master := prf(pre, "master secret", seed, 48)
	seed2 := append(append([]byte{}, serverRandom...), clientRandom...)
	kb := prf(master, "key expansion", seed2, 2*keyLen+8)
	return keys{
		clientKey: kb[:keyLen], serverKey: kb[keyLen : 2*keyLen],
		clientIV: kb[2*keyLen : 2*keyLen+4], serverIV: kb[2*keyLen+4 : 2*keyLen+8],
		master: master,
	}
}

func certSuiteFor(cert *tls.Certificate) (uint16, uint16, error) {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return 0, 0, errors.New("dtls: certificate private key cannot sign")
	}
	switch pub := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return 0, 0, errors.New("dtls: only P-256 ECDSA certificates are supported")
		}
		return CipherECDHE_ECDSA_AES128_GCM_SHA256, sigECDSAP256SHA256, nil
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return 0, 0, errors.New("dtls: RSA certificate keys must be at least 2048 bits")
		}
		return CipherECDHE_RSA_AES128_GCM_SHA256, sigRSAPKCS1SHA256, nil
	}
	return 0, 0, errors.New("dtls: unsupported certificate key type")
}

func signServerParams(signer crypto.Signer, sigAlg uint16, data []byte) ([]byte, error) {
	d := sha256.Sum256(data)
	return signer.Sign(rand.Reader, d[:], crypto.SHA256)
}

func verifyServerParams(pub crypto.PublicKey, sigAlg uint16, data, sig []byte) error {
	d := sha256.Sum256(data)
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		if sigAlg != sigECDSAP256SHA256 || p.Curve != elliptic.P256() {
			return errors.New("dtls: signature algorithm does not match ECDSA certificate")
		}
		if !ecdsa.VerifyASN1(p, d[:], sig) {
			return errors.New("dtls: bad ServerKeyExchange signature")
		}
		return nil
	case *rsa.PublicKey:
		if sigAlg != sigRSAPKCS1SHA256 {
			return errors.New("dtls: signature algorithm does not match RSA certificate")
		}
		return rsa.VerifyPKCS1v15(p, crypto.SHA256, d[:], sig)
	}
	return errors.New("dtls: unsupported server key type")
}

func buildCertificateMsg(cert *tls.Certificate) []byte {
	var list []byte
	for _, der := range cert.Certificate {
		list = append(list, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
		list = append(list, der...)
	}
	return append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
}

func parseCertificateMsg(b []byte) ([]*x509.Certificate, error) {
	if len(b) < 3 || get24(b) != len(b)-3 {
		return nil, errors.New("dtls: bad Certificate message")
	}
	b = b[3:]
	var certs []*x509.Certificate
	for len(b) > 0 {
		if len(b) < 3 || 3+get24(b) > len(b) {
			return nil, errors.New("dtls: bad certificate entry")
		}
		l := get24(b)
		c, err := x509.ParseCertificate(b[3 : 3+l])
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
		b = b[3+l:]
	}
	if len(certs) == 0 {
		return nil, errors.New("dtls: server sent no certificate")
	}
	return certs, nil
}

func (cfg *Config) certMode() bool { return len(cfg.Certificates) > 0 }

// ---- server ----

func buildCertServerHello(random []byte, suite uint16, pointFormats bool) []byte {
	b := append(append([]byte{}, version...), random...)
	b = append(b, 0, byte(suite>>8), byte(suite), 0)
	ext := []byte{0xff, 0x01, 0, 1, 0} // renegotiation_info (RFC 5746)
	if pointFormats {
		ext = append(ext, 0x00, 0x0b, 0, 2, 1, 0) // ec_point_formats: uncompressed
	}
	b = append(b, byte(len(ext)>>8), byte(len(ext)))
	return append(b, ext...)
}

// serverCertFlight runs the rest of the server handshake once the cookie
// exchange has authenticated the client's address. conn.epochSeq[0] has
// already been advanced past the HelloVerifyRequest.
func serverCertFlight(pc net.PacketConn, conn *Conn, cfg Config, ch *clientHello, buf []byte) (*Conn, error) {
	cert := &cfg.Certificates[0]
	suite, sigAlg, err := certSuiteFor(cert)
	if err != nil {
		return nil, err
	}
	if !hasU16(ch.ciphers, suite) {
		return nil, errors.New("dtls: client does not offer the certificate's cipher suite")
	}
	if len(ch.ext.groups) > 0 && !hasU16(ch.ext.groups, groupP256) {
		return nil, errors.New("dtls: client does not support P-256")
	}
	if len(ch.ext.sigAlgs) > 0 && !hasU16(ch.ext.sigAlgs, sigAlg) {
		return nil, errors.New("dtls: client does not support the certificate signature algorithm")
	}
	conn.keyLen = 16
	conn.cipherSuite = suite
	conn.forwardSecret = true
	serverRandom := make([]byte, 32)
	_, _ = rand.Read(serverRandom)
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	params := append([]byte{3, 0, groupP256, byte(len(pub))}, pub...)
	signed := append(append(append([]byte{}, ch.random...), serverRandom...), params...)
	sig, err := signServerParams(cert.PrivateKey.(crypto.Signer), sigAlg, signed)
	if err != nil {
		return nil, err
	}
	ske := append(append([]byte{}, params...), byte(sigAlg>>8), byte(sigAlg), byte(len(sig)>>8), byte(len(sig)))
	ske = append(ske, sig...)

	transcript := [][]byte{ch.raw}
	seq := uint16(1) // the HelloVerifyRequest was server message 0
	for _, m := range []struct {
		typ  byte
		body []byte
	}{
		{2, buildCertServerHello(serverRandom, suite, ch.ext.hasPoints)},
		{11, buildCertificateMsg(cert)},
		{12, ske},
		{14, nil},
	} {
		full, err := conn.sendHandshake(0, m.typ, seq, m.body)
		if err != nil {
			return nil, err
		}
		transcript = append(transcript, full)
		seq++
	}

	// Client flight: ClientKeyExchange, ChangeCipherSpec, Finished.
	var re reassembler
	re.next = ch.msgSeq + 1
	var cke handshakeMsg
	haveCKE, haveCCS := false, false
	deadline := time.Now().Add(cfg.timeout())
	for {
		_ = pc.SetReadDeadline(deadline)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		if addr.String() != conn.remote.String() {
			continue
		}
		recs, err := parseRecords(buf[:n])
		if err != nil {
			continue
		}
		for _, r := range recs {
			switch {
			case r.typ == 22 && r.epoch == 0:
				if err := re.add(r.data); err != nil {
					return nil, err
				}
				for {
					m, ok := re.pop()
					if !ok {
						break
					}
					if m.typ == 16 && !haveCKE {
						cke, haveCKE = m, true
						transcript = append(transcript, m.raw)
						if len(m.body) < 2 || int(m.body[0]) != len(m.body)-1 {
							return nil, errors.New("dtls: bad ClientKeyExchange")
						}
						peer, err := ecdh.P256().NewPublicKey(m.body[1:])
						if err != nil {
							return nil, fmt.Errorf("dtls: bad client ECDHE key: %w", err)
						}
						pre, err := priv.ECDH(peer)
						if err != nil {
							return nil, err
						}
						conn.k = deriveFromPremaster(pre, ch.random, serverRandom, 16)
					}
				}
			case r.typ == 20 && r.epoch == 0:
				haveCCS = true
			case r.typ == 22 && r.epoch == 1:
				if !haveCKE || !haveCCS {
					continue // Finished must follow both
				}
				_ = cke
				plain, err := conn.decryptRecord(r)
				if err != nil {
					return nil, err
				}
				m, err := parseHandshake(plain)
				if err != nil || m.typ != 20 {
					return nil, errors.New("dtls: bad client Finished")
				}
				if !hmac.Equal(m.body, finishedVerify(conn.k.master, "client finished", transcript)) {
					return nil, errors.New("dtls: client Finished verify failed")
				}
				transcript = append(transcript, m.raw)
				if err := conn.sendRecord(20, 0, []byte{1}); err != nil {
					return nil, err
				}
				sfin := marshalHandshake(20, seq, finishedVerify(conn.k.master, "server finished", transcript))
				if err := conn.sendRecord(22, 1, sfin); err != nil {
					return nil, err
				}
				return conn, nil
			}
		}
	}
}

// ---- client ----

func buildCertClientHello(random, cookie []byte) []byte {
	b := append([]byte{}, version...)
	b = append(b, random...)
	b = append(b, 0, byte(len(cookie)))
	b = append(b, cookie...)
	b = append(b, 0, 4, 0xc0, 0x2b, 0xc0, 0x2f) // cipher suites
	b = append(b, 1, 0)                         // compression: null
	ext := []byte{
		0x00, 0x0a, 0, 4, 0, 2, 0, groupP256, // supported_groups: P-256
		0x00, 0x0b, 0, 2, 1, 0, // ec_point_formats: uncompressed
		0x00, 0x0d, 0, 6, 0, 4, 0x04, 0x03, 0x04, 0x01, // signature_algorithms
		0xff, 0x01, 0, 1, 0, // renegotiation_info
	}
	b = append(b, byte(len(ext)>>8), byte(len(ext)))
	return append(b, ext...)
}

func clientCertHandshake(pc net.PacketConn, remote net.Addr, cfg Config) (*Conn, error) {
	_ = pc.SetReadDeadline(time.Now().Add(cfg.timeout()))
	defer pc.SetReadDeadline(time.Time{})
	clientRandom := make([]byte, 32)
	_, _ = rand.Read(clientRandom)
	conn := &Conn{pc: pc, remote: remote, keyLen: 16}
	buf := make([]byte, 65535)
	var cookie []byte
	var chMsg []byte
	msgSeq := uint16(0)
	var re reassembler
	var flight []handshakeMsg
	var serverRandom []byte

	// Flights 1-2: ClientHello (retried with the cookie) until the server
	// flight through ServerHelloDone has been received.
	for done := false; !done; {
		chBody := buildCertClientHello(clientRandom, cookie)
		var err error
		if chMsg, err = conn.sendHandshake(0, 1, msgSeq, chBody); err != nil {
			return nil, err
		}
		msgSeq++ // the ClientHello just sent consumed this sequence number
		re = reassembler{next: 0}
		if cookie != nil {
			re.next = 1 // the HelloVerifyRequest was server message 0
		}
		flight = nil
		sawHVR := false
		for !done && !sawHVR {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return nil, err
			}
			if addr.String() != remote.String() {
				continue
			}
			recs, err := parseRecords(buf[:n])
			if err != nil {
				continue
			}
			for _, r := range recs {
				if r.typ != 22 || r.epoch != 0 {
					continue
				}
				// A HelloVerifyRequest is server message 0 and unfragmented.
				if len(r.data) >= 12 && r.data[0] == 3 && cookie == nil {
					m, err := parseHandshake(r.data)
					if err != nil || len(m.body) < 3 || len(m.body) < 3+int(m.body[2]) {
						return nil, errors.New("dtls: bad HelloVerifyRequest")
					}
					cookie = append([]byte{}, m.body[3:3+int(m.body[2])]...)
					sawHVR = true
					break
				}
				if err := re.add(r.data); err != nil {
					return nil, err
				}
				for {
					m, ok := re.pop()
					if !ok {
						break
					}
					flight = append(flight, m)
					if m.typ == 14 {
						done = true
					}
				}
			}
		}
	}

	// Interpret the server flight.
	var certs []*x509.Certificate
	var ske []byte
	transcript := [][]byte{chMsg}
	var suite uint16
	for _, m := range flight {
		transcript = append(transcript, m.raw)
		switch m.typ {
		case 2:
			if len(m.body) < 2+32+1+2+1 {
				return nil, errors.New("dtls: short ServerHello")
			}
			serverRandom = m.body[2:34]
			sidLen := int(m.body[34])
			if 35+sidLen+3 > len(m.body) {
				return nil, errors.New("dtls: short ServerHello")
			}
			suite = binary.BigEndian.Uint16(m.body[35+sidLen:])
		case 11:
			var err error
			if certs, err = parseCertificateMsg(m.body); err != nil {
				return nil, err
			}
		case 12:
			ske = m.body
		case 13:
			return nil, errors.New("dtls: server requested a client certificate (not supported)")
		}
	}
	if serverRandom == nil || certs == nil || ske == nil {
		return nil, errors.New("dtls: incomplete server flight")
	}
	if suite != CipherECDHE_ECDSA_AES128_GCM_SHA256 && suite != CipherECDHE_RSA_AES128_GCM_SHA256 {
		return nil, fmt.Errorf("dtls: server selected unsupported cipher suite 0x%04x", suite)
	}
	if !cfg.InsecureSkipVerify {
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		if _, err := certs[0].Verify(x509.VerifyOptions{
			DNSName: cfg.ServerName, Roots: cfg.RootCAs, Intermediates: inter,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return nil, fmt.Errorf("dtls: server certificate: %w", err)
		}
	}
	// ServerKeyExchange: curve(3) group(2) len(1) point sigalg(2) siglen(2) sig.
	if len(ske) < 4 || ske[0] != 3 || binary.BigEndian.Uint16(ske[1:]) != groupP256 {
		return nil, errors.New("dtls: unsupported ECDHE parameters")
	}
	pl := int(ske[3])
	if len(ske) < 4+pl+4 {
		return nil, errors.New("dtls: short ServerKeyExchange")
	}
	params, rest := ske[:4+pl], ske[4+pl:]
	sigAlg := binary.BigEndian.Uint16(rest)
	sl := int(binary.BigEndian.Uint16(rest[2:]))
	if len(rest) != 4+sl {
		return nil, errors.New("dtls: bad ServerKeyExchange signature length")
	}
	signed := append(append(append([]byte{}, clientRandom...), serverRandom...), params...)
	if err := verifyServerParams(certs[0].PublicKey, sigAlg, signed, rest[4:]); err != nil {
		return nil, err
	}
	srvPub, err := ecdh.P256().NewPublicKey(ske[4 : 4+pl])
	if err != nil {
		return nil, fmt.Errorf("dtls: bad server ECDHE key: %w", err)
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pre, err := priv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}
	conn.k = deriveFromPremaster(pre, clientRandom, serverRandom, 16)

	// Flight 3.
	cpub := priv.PublicKey().Bytes()
	full, err := conn.sendHandshake(0, 16, msgSeq, append([]byte{byte(len(cpub))}, cpub...))
	if err != nil {
		return nil, err
	}
	msgSeq++
	transcript = append(transcript, full)
	if err := conn.sendRecord(20, 0, []byte{1}); err != nil {
		return nil, err
	}
	fin := marshalHandshake(20, msgSeq, finishedVerify(conn.k.master, "client finished", transcript))
	transcript = append(transcript, fin)
	if err := conn.sendRecord(22, 1, fin); err != nil {
		return nil, err
	}
	// Flight 4: server CCS + Finished.
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		if addr.String() != remote.String() {
			continue
		}
		recs, err := parseRecords(buf[:n])
		if err != nil {
			continue
		}
		for _, r := range recs {
			if r.typ != 22 || r.epoch != 1 {
				continue
			}
			plain, err := conn.decryptRecord(r)
			if err != nil {
				return nil, err
			}
			m, err := parseHandshake(plain)
			if err != nil || m.typ != 20 {
				return nil, errors.New("dtls: bad server Finished")
			}
			if !bytes.Equal(m.body, finishedVerify(conn.k.master, "server finished", transcript)) {
				return nil, errors.New("dtls: server Finished verify failed")
			}
			return conn, nil
		}
	}
}
