package dtls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

func (cfg *Config) timeout() time.Duration {
	if cfg.HandshakeTimeout > 0 {
		return cfg.HandshakeTimeout
	}
	return 10 * time.Second
}

func cookieFor(secret []byte, addr net.Addr, clientRandom []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(addr.String()))
	mac.Write(clientRandom)
	return mac.Sum(nil)[:16]
}

type clientHello struct {
	random  []byte
	cookie  []byte
	ciphers []uint16
	raw     []byte
	msgSeq  uint16
	ext     helloExt
}

func parseClientHello(m handshakeMsg) (*clientHello, error) {
	b := m.body
	if len(b) < 2+32+1 {
		return nil, errors.New("dtls: short ClientHello")
	}
	ch := &clientHello{random: append([]byte{}, b[2:34]...), raw: m.raw, msgSeq: m.msgSeq}
	pos := 34
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos >= len(b) {
		return nil, errors.New("dtls: short ClientHello cookie")
	}
	cookieLen := int(b[pos])
	pos++
	if pos+cookieLen+2 > len(b) {
		return nil, errors.New("dtls: short ClientHello cookie")
	}
	ch.cookie = append([]byte{}, b[pos:pos+cookieLen]...)
	pos += cookieLen
	csLen := int(binary.BigEndian.Uint16(b[pos:]))
	pos += 2
	for i := 0; i+1 < csLen && pos+i+1 < len(b); i += 2 {
		ch.ciphers = append(ch.ciphers, binary.BigEndian.Uint16(b[pos+i:]))
	}
	ch.ext = parseHelloExtensions(b, pos+csLen)
	return ch, nil
}

func buildClientHello(random, cookie []byte) []byte {
	return buildClientHelloOpts(random, cookie, false)
}

func buildClientHelloOpts(random, cookie []byte, ecdhePSK bool) []byte {
	body := append([]byte{}, version...)
	body = append(body, random...)
	body = append(body, 0) // session id
	body = append(body, byte(len(cookie)))
	body = append(body, cookie...)
	if ecdhePSK {
		body = append(body, 0, 6, 0xc0, 0x37, 0x00, 0xa8, 0x00, 0xa9)
	} else {
		body = append(body, 0, 4, 0x00, 0xa8, 0x00, 0xa9) // cipher suites
	}
	body = append(body, 1, 0) // compression: null
	if ecdhePSK {
		ext := []byte{
			0x00, 0x0a, 0, 4, 0, 2, 0, groupP256, // supported_groups
			0x00, 0x0b, 0, 2, 1, 0, // ec_point_formats: uncompressed
			0xff, 0x01, 0, 1, 0, // renegotiation_info
		}
		body = append(body, byte(len(ext)>>8), byte(len(ext)))
		body = append(body, ext...)
	}
	return body
}

// ServerHandshake runs the server side for one peer. It reads the
// first datagram(s) from pc; subsequent app data uses Conn.Read.
// The caller owns pc and should route by peer address: for a
// multi-client server, demultiplex first (see coap DTLS server in
// the vayu root package for a single-peer-at-a-time example).
func ServerHandshake(pc net.PacketConn, cfg Config) (*Conn, error) {
	secret := cfg.CookieSecret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	_ = pc.SetReadDeadline(time.Now().Add(cfg.timeout()))
	defer pc.SetReadDeadline(time.Time{})
	buf := make([]byte, 65535)
	var remote net.Addr
	var ch *clientHello
	// Flight 1 + HelloVerifyRequest loop.
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		recs, err := parseRecords(buf[:n])
		if err != nil || len(recs) == 0 || recs[0].typ != 22 {
			continue
		}
		m, err := parseHandshake(recs[0].data)
		if err != nil || m.typ != 1 {
			continue
		}
		parsed, err := parseClientHello(m)
		if err != nil {
			return nil, err
		}
		remote = addr
		want := cookieFor(secret, addr, parsed.random)
		if !hmac.Equal(parsed.cookie, want) {
			body := append(append([]byte{}, version...), byte(len(want)))
			body = append(body, want...)
			hvr := marshalHandshake(3, 0, body)
			_, err = pc.WriteTo(marshalRecord(record{typ: 22, epoch: 0, seq: 0, data: hvr}), addr)
			if err != nil {
				return nil, err
			}
			continue
		}
		ch = parsed
		break
	}
	// The HelloVerifyRequest used handshake and record sequence zero.
	// Continue both sequences for the authenticated server flight.
	conn := &Conn{pc: pc, remote: remote, isServer: true, keyLen: 16}
	conn.epochSeq[0] = 1
	if cfg.certMode() && (hasU16(ch.ciphers, CipherECDHE_ECDSA_AES128_GCM_SHA256) || hasU16(ch.ciphers, CipherECDHE_RSA_AES128_GCM_SHA256)) {
		return serverCertFlight(pc, conn, cfg, ch, buf)
	}
	// Cipher selection. ECDHE-PSK (forward secrecy) is preferred when
	// enabled and offered; RequireECDHEPSK refuses plain PSK.
	cipherSuite, keyLen := uint16(0), 0
	if (cfg.EnableECDHEPSK || cfg.RequireECDHEPSK) && hasU16(ch.ciphers, CipherECDHE_PSK_AES128_GCM_SHA256) {
		cipherSuite, keyLen = CipherECDHE_PSK_AES128_GCM_SHA256, 16
	} else if cfg.RequireECDHEPSK {
		return nil, errors.New("dtls: ECDHE-PSK required but not offered by client")
	} else {
		for _, cs := range ch.ciphers {
			if cs == CipherPSK_AES128_GCM_SHA256 {
				cipherSuite, keyLen = cs, 16
				break
			}
			if cs == CipherPSK_AES256_GCM_SHA384 && cipherSuite == 0 {
				cipherSuite, keyLen = cs, 32
			}
		}
	}
	if cipherSuite == 0 {
		return nil, errors.New("dtls: no supported PSK cipher suite offered")
	}
	conn.cipherSuite = cipherSuite
	conn.forwardSecret = cipherSuite == CipherECDHE_PSK_AES128_GCM_SHA256
	var ecdhePriv *ecdh.PrivateKey
	if conn.forwardSecret {
		var err error
		ecdhePriv, err = ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	serverRandom := make([]byte, 32)
	_, _ = rand.Read(serverRandom)
	conn.keyLen = keyLen
	transcript := [][]byte{ch.raw}
	// Flight 2: ServerHello, ServerKeyExchange (hint), ServerHelloDone.
	serverMsgSeq := uint16(1) // HVR was server handshake message zero.
	shBody := append(append([]byte{}, version...), serverRandom...)
	shBody = append(shBody, 0, byte(cipherSuite>>8), byte(cipherSuite), 0)
	// RFC 5746 secure-renegotiation indication. Current OpenSSL clients
	// reject a DTLS 1.2 ServerHello that omits this extension.
	shBody = append(shBody, 0, 5, 0xff, 0x01, 0, 1, 0)
	sh := marshalHandshake(2, serverMsgSeq, shBody)
	serverMsgSeq++
	transcript = append(transcript, sh)
	if err := conn.sendRecord(22, 0, sh); err != nil {
		return nil, err
	}
	hint := cfg.Identity
	skeBody := append([]byte{byte(len(hint) >> 8), byte(len(hint))}, hint...)
	if ecdhePriv != nil {
		// RFC 5489 ServerKeyExchange: psk_identity_hint + ServerECDHParams.
		pub := ecdhePriv.PublicKey().Bytes()
		skeBody = append(skeBody, 3, 0, groupP256, byte(len(pub)))
		skeBody = append(skeBody, pub...)
	}
	ske := marshalHandshake(12, serverMsgSeq, skeBody)
	serverMsgSeq++
	transcript = append(transcript, ske)
	if err := conn.sendRecord(22, 0, ske); err != nil {
		return nil, err
	}
	shd := marshalHandshake(14, serverMsgSeq, nil)
	serverMsgSeq++
	transcript = append(transcript, shd)
	if err := conn.sendRecord(22, 0, shd); err != nil {
		return nil, err
	}
	// Flight 3: ClientKeyExchange, CCS, Finished (encrypted).
	var identity string
	var ecdheZ []byte
	var clientFinished []byte
	for identity == "" || clientFinished == nil {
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
			switch {
			case r.typ == 22 && r.epoch == 0:
				m, err := parseHandshake(r.data)
				if err != nil || m.typ != 16 {
					continue
				}
				if len(m.body) < 2 {
					return nil, errors.New("dtls: short ClientKeyExchange")
				}
				idLen := int(binary.BigEndian.Uint16(m.body))
				if len(m.body) < 2+idLen {
					return nil, errors.New("dtls: short identity")
				}
				identity = string(m.body[2 : 2+idLen])
				if ecdhePriv != nil {
					rest := m.body[2+idLen:]
					if len(rest) < 1 || int(rest[0]) != len(rest)-1 {
						return nil, errors.New("dtls: bad ECDHE ClientKeyExchange point")
					}
					peer, err := ecdh.P256().NewPublicKey(rest[1:])
					if err != nil {
						return nil, fmt.Errorf("dtls: bad client ECDHE key: %w", err)
					}
					z, err := ecdhePriv.ECDH(peer)
					if err != nil {
						return nil, err
					}
					ecdheZ = z
				}
				conn.peerIdentity = identity
				transcript = append(transcript, m.raw)
			case r.typ == 20: // ChangeCipherSpec
			case r.typ == 22 && r.epoch == 1:
				clientFinished = r.data
				// stash record for decrypt below
				conn.recvMax = r.seq
				conn.recvWin = 1
				plain, err := decryptWith(conn, r, identity, cfg, ch.random, serverRandom, keyLen, ecdheZ)
				if err != nil {
					return nil, err
				}
				m, err := parseHandshake(plain)
				if err != nil || m.typ != 20 {
					return nil, errors.New("dtls: bad client Finished")
				}
				want := finishedVerify(conn.k.master, "client finished", transcript)
				if !hmac.Equal(m.body, want) {
					return nil, errors.New("dtls: client Finished verify failed")
				}
				transcript = append(transcript, m.raw)
			}
		}
	}
	// Flight 4: CCS + server Finished.
	if err := conn.sendRecord(20, 0, []byte{1}); err != nil {
		return nil, err
	}
	sfin := marshalHandshake(20, serverMsgSeq, finishedVerify(conn.k.master, "server finished", transcript))
	if err := conn.sendRecord(22, 1, sfin); err != nil {
		return nil, err
	}
	return conn, nil
}

func decryptWith(conn *Conn, r record, identity string, cfg Config, clientRandom, serverRandom []byte, keyLen int, ecdheZ []byte) ([]byte, error) {
	if identity == "" {
		return nil, errors.New("dtls: Finished before ClientKeyExchange")
	}
	var psk []byte
	var ok bool
	if cfg.LookupPSK != nil {
		psk, ok = cfg.LookupPSK(identity)
	} else if identity == cfg.Identity {
		psk, ok = cfg.Key, true
	}
	if !ok || len(psk) == 0 {
		return nil, fmt.Errorf("dtls: unknown PSK identity %q", identity)
	}
	if ecdheZ != nil {
		conn.k = deriveECDHEPSKKeys(ecdheZ, psk, clientRandom, serverRandom, keyLen)
	} else {
		conn.k = deriveKeys(psk, clientRandom, serverRandom, keyLen)
	}
	// decryptRecord replay check already seeded by caller.
	savedMax, savedWin := conn.recvMax, conn.recvWin
	conn.recvMax, conn.recvWin = 0, 0
	if r.seq == 0 {
		conn.recvWin = 0
	} else {
		conn.recvMax = r.seq - 1
	}
	plain, err := conn.decryptRecord(r)
	_ = savedMax
	_ = savedWin
	return plain, err
}

func finishedVerify(master []byte, label string, transcript [][]byte) []byte {
	h := sha256.New()
	for _, m := range transcript {
		h.Write(m)
	}
	return prf(master, label, h.Sum(nil), 12)
}

// ClientHandshake runs the client side to remote.
func ClientHandshake(pc net.PacketConn, remote net.Addr, cfg Config) (*Conn, error) {
	if cfg.Identity == "" && len(cfg.Key) == 0 {
		return clientCertHandshake(pc, remote, cfg)
	}
	_ = pc.SetReadDeadline(time.Now().Add(cfg.timeout()))
	defer pc.SetReadDeadline(time.Time{})
	clientRandom := make([]byte, 32)
	_, _ = rand.Read(clientRandom)
	conn := &Conn{pc: pc, remote: remote, isServer: false, keyLen: 16}
	buf := make([]byte, 65535)
	var cookie []byte
	var serverRandom []byte
	var transcript [][]byte
	var cipherSuite uint16
	var skeBody []byte
	msgSeq := uint16(0)
	// Flights 1-2 with HelloVerifyRequest retry.
	for serverRandom == nil {
		chBody := buildClientHelloOpts(clientRandom, cookie, cfg.EnableECDHEPSK || cfg.RequireECDHEPSK)
		chMsg := marshalHandshake(1, msgSeq, chBody)
		msgSeq++
		if err := conn.sendRecord(22, 0, chMsg); err != nil {
			return nil, err
		}
		// Read flight: HVR, or ServerHello+...
		gotFlight := false
		for !gotFlight {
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
				m, err := parseHandshake(r.data)
				if err != nil {
					continue
				}
				switch m.typ {
				case 3: // HelloVerifyRequest
					if len(m.body) < 3 {
						return nil, errors.New("dtls: short HelloVerifyRequest")
					}
					cl := int(m.body[2])
					if len(m.body) < 3+cl {
						return nil, errors.New("dtls: short cookie")
					}
					cookie = append([]byte{}, m.body[3:3+cl]...)
					gotFlight = true
				case 2: // ServerHello
					if len(m.body) < 2+32+1+2+1 {
						return nil, errors.New("dtls: short ServerHello")
					}
					serverRandom = append([]byte{}, m.body[2:34]...)
					sidLen := int(m.body[34])
					if len(m.body) < 35+sidLen+2 {
						return nil, errors.New("dtls: short ServerHello cipher suite")
					}
					cipherSuite = binary.BigEndian.Uint16(m.body[35+sidLen:])
					transcript = [][]byte{chMsg, m.raw}
					gotFlight = true
				case 12, 14: // ServerKeyExchange, ServerHelloDone
					if m.typ == 12 {
						skeBody = append([]byte{}, m.body...)
					}
					transcript = append(transcript, m.raw)
					if m.typ == 14 {
						gotFlight = true
					}
				}
			}
			if serverRandom != nil {
				// keep reading until ServerHelloDone in this flight
				done := false
				for _, t := range transcript {
					if t[0] == 14 {
						done = true
					}
				}
				gotFlight = done
			}
		}
	}
	conn.cipherSuite = cipherSuite
	conn.forwardSecret = cipherSuite == CipherECDHE_PSK_AES128_GCM_SHA256
	if cfg.RequireECDHEPSK && !conn.forwardSecret {
		return nil, errors.New("dtls: ECDHE-PSK required but server selected plain PSK (downgrade refused)")
	}
	keyLen := 16
	if cipherSuite == CipherPSK_AES256_GCM_SHA384 {
		keyLen = 32
	}
	conn.keyLen = keyLen
	ckeBody := append([]byte{byte(len(cfg.Identity) >> 8), byte(len(cfg.Identity))}, cfg.Identity...)
	if conn.forwardSecret {
		// SKE: psk_identity_hint + ServerECDHParams (named curve P-256).
		if len(skeBody) < 2 {
			return nil, errors.New("dtls: missing ECDHE ServerKeyExchange")
		}
		hintLen := int(binary.BigEndian.Uint16(skeBody))
		params := skeBody[2+hintLen:]
		if len(params) < 4 || params[0] != 3 || binary.BigEndian.Uint16(params[1:3]) != groupP256 ||
			int(params[3]) != len(params)-4 {
			return nil, errors.New("dtls: unsupported ECDHE ServerKeyExchange params")
		}
		peer, err := ecdh.P256().NewPublicKey(params[4:])
		if err != nil {
			return nil, fmt.Errorf("dtls: bad server ECDHE key: %w", err)
		}
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		z, err := priv.ECDH(peer)
		if err != nil {
			return nil, err
		}
		conn.k = deriveECDHEPSKKeys(z, cfg.Key, clientRandom, serverRandom, keyLen)
		pub := priv.PublicKey().Bytes()
		ckeBody = append(ckeBody, byte(len(pub)))
		ckeBody = append(ckeBody, pub...)
	} else {
		conn.k = deriveKeys(cfg.Key, clientRandom, serverRandom, keyLen)
	}
	// Flight 3: ClientKeyExchange, CCS, Finished.
	cke := marshalHandshake(16, msgSeq, ckeBody)
	msgSeq++
	transcript = append(transcript, cke)
	if err := conn.sendRecord(22, 0, cke); err != nil {
		return nil, err
	}
	if err := conn.sendRecord(20, 0, []byte{1}); err != nil {
		return nil, err
	}
	fin := marshalHandshake(20, msgSeq, finishedVerify(conn.k.master, "client finished", transcript))
	msgSeq++
	transcript = append(transcript, fin)
	if err := conn.sendRecord(22, 1, fin); err != nil {
		return nil, err
	}
	// Flight 4: CCS + server Finished.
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
			if r.typ == 22 && r.epoch == 1 {
				plain, err := conn.decryptRecord(r)
				if err != nil {
					return nil, err
				}
				m, err := parseHandshake(plain)
				if err != nil || m.typ != 20 {
					return nil, errors.New("dtls: bad server Finished")
				}
				want := finishedVerify(conn.k.master, "server finished", transcript)
				if !bytes.Equal(m.body, want) {
					return nil, errors.New("dtls: server Finished verify failed")
				}
				return conn, nil
			}
		}
	}
}

func hmacEqual(a, b []byte) bool { return hmac.Equal(a, b) }
