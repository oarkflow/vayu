// Package dtls is a dependency-free DTLS 1.2 PSK implementation
// (RFC 6347 + RFC 4279 + RFC 5288): TLS_PSK_WITH_AES_128_GCM_SHA256
// and AES_256_GCM_SHA384 key derivation with SHA-256 PRF for the
// 128 suite. PSK is the standard CoAP/IoT mode (RFC 7252 §9).
// Certificate-based DTLS (ECDHE_ECDSA / ECDHE_RSA, see cert.go) is
// supported; DTLS 1.3 and client certificates are not.
//
// The transport is any net.PacketConn, so it runs over UDP in
// production and in-memory pipes in tests.
package dtls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	CipherPSK_AES128_GCM_SHA256 = 0x00a8
	CipherPSK_AES256_GCM_SHA384 = 0x00a9
	// CipherECDHE_PSK_AES128_GCM_SHA256 is TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256
	// (RFC 5489): PSK authentication with ECDHE forward secrecy (P-256).
	CipherECDHE_PSK_AES128_GCM_SHA256 = 0xc037
)

var version = []byte{0xfe, 0xfd} // DTLS 1.2

// Config for PSK server/client.
type Config struct {
	// Identity -> key lookup (server). Return nil,false to reject.
	LookupPSK func(identity string) ([]byte, bool)
	// Identity and Key (client; also server hint when set).
	Identity string
	Key      []byte
	// CookieSecret for HelloVerifyRequest cookies (server).
	// Random per-process when empty.
	CookieSecret     []byte
	HandshakeTimeout time.Duration

	// Certificate mode (ECDHE_ECDSA / ECDHE_RSA with AES-128-GCM).
	// Server: Certificates[0] is the chain presented to clients. When set,
	// and the client offers a matching suite, certificates are used
	// instead of PSK.
	Certificates []tls.Certificate
	// Client: when Identity and Key are both empty the client uses
	// certificate mode and verifies the server against RootCAs and
	// ServerName. InsecureSkipVerify disables that check (testing only).
	RootCAs            *x509.CertPool
	ServerName         string
	InsecureSkipVerify bool

	// EnableECDHEPSK offers/selects TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256
	// (forward secrecy) when both peers support it. RequireECDHEPSK
	// additionally fails the handshake if ECDHE-PSK is not negotiated
	// (no silent downgrade to plain PSK). Opt-in; default off keeps
	// the pre-Kavach wire behaviour.
	EnableECDHEPSK  bool
	RequireECDHEPSK bool

	// Listener limits (see NewListener). Zero selects the defaults.
	MaxPeers        int
	PeerIdleTimeout time.Duration
}

type record struct {
	typ   byte
	epoch uint16
	seq   uint64
	data  []byte
}

func marshalRecord(r record) []byte {
	out := make([]byte, 13+len(r.data))
	out[0] = r.typ
	copy(out[1:3], version)
	binary.BigEndian.PutUint16(out[3:5], r.epoch)
	for i := 0; i < 6; i++ {
		out[5+i] = byte(r.seq >> (40 - 8*i))
	}
	binary.BigEndian.PutUint16(out[11:13], uint16(len(r.data)))
	copy(out[13:], r.data)
	return out
}

func parseRecords(buf []byte) ([]record, error) {
	var out []record
	for len(buf) > 0 {
		if len(buf) < 13 {
			return nil, errors.New("dtls: short record")
		}
		n := int(binary.BigEndian.Uint16(buf[11:13]))
		if len(buf) < 13+n {
			return nil, errors.New("dtls: truncated record")
		}
		var seq uint64
		for i := 0; i < 6; i++ {
			seq = seq<<8 | uint64(buf[5+i])
		}
		out = append(out, record{
			typ: buf[0], epoch: binary.BigEndian.Uint16(buf[3:5]),
			seq: seq, data: append([]byte{}, buf[13:13+n]...),
		})
		buf = buf[13+n:]
	}
	return out, nil
}

// handshake message: type(1) len(3) msg_seq(2) frag_off(3) frag_len(3) body
func marshalHandshake(typ byte, msgSeq uint16, body []byte) []byte {
	out := make([]byte, 12+len(body))
	out[0] = typ
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	binary.BigEndian.PutUint16(out[4:6], msgSeq)
	out[9] = byte(len(body) >> 16)
	out[10] = byte(len(body) >> 8)
	out[11] = byte(len(body))
	copy(out[12:], body)
	return out
}

type handshakeMsg struct {
	typ    byte
	msgSeq uint16
	body   []byte
	raw    []byte // normalized for transcript hash (frag_off=0)
}

func parseHandshake(data []byte) (handshakeMsg, error) {
	if len(data) < 12 {
		return handshakeMsg{}, errors.New("dtls: short handshake")
	}
	n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	fragOff := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	fragLen := int(data[9])<<16 | int(data[10])<<8 | int(data[11])
	if fragOff != 0 || fragLen != n || len(data) < 12+n {
		return handshakeMsg{}, errors.New("dtls: fragmented handshake not supported")
	}
	raw := append([]byte{}, data[:12+n]...)
	return handshakeMsg{
		typ: data[0], msgSeq: binary.BigEndian.Uint16(data[4:6]),
		body: append([]byte{}, data[12:12+n]...), raw: raw,
	}, nil
}

// PRF is the TLS 1.2 P_hash PRF with SHA-256.
func prf(secret []byte, label string, seed []byte, length int) []byte {
	labelSeed := append([]byte(label), seed...)
	var out []byte
	a := labelSeed
	for len(out) < length {
		mac := hmac.New(sha256.New, secret)
		mac.Write(a)
		a = mac.Sum(nil)
		mac = hmac.New(sha256.New, secret)
		mac.Write(a)
		mac.Write(labelSeed)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:length]
}

type keys struct {
	clientKey, serverKey []byte
	clientIV, serverIV   []byte
	master               []byte
}

func deriveKeys(psk, clientRandom, serverRandom []byte, keyLen int) keys {
	// PSK pre-master: len(other)+other(zeros) + len(psk)+psk
	pre := make([]byte, 0, 4+2*len(psk))
	pre = append(pre, byte(len(psk)>>8), byte(len(psk)))
	pre = append(pre, make([]byte, len(psk))...)
	pre = append(pre, byte(len(psk)>>8), byte(len(psk)))
	pre = append(pre, psk...)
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

// deriveECDHEPSKKeys: RFC 5489 premaster is
// len(Z) || Z || len(PSK) || PSK, Z the ECDHE shared secret.
func deriveECDHEPSKKeys(z, psk, clientRandom, serverRandom []byte, keyLen int) keys {
	pre := make([]byte, 0, 4+len(z)+len(psk))
	pre = append(pre, byte(len(z)>>8), byte(len(z)))
	pre = append(pre, z...)
	pre = append(pre, byte(len(psk)>>8), byte(len(psk)))
	pre = append(pre, psk...)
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

func gcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

// Conn is an established DTLS-PSK association over a PacketConn.
// One Conn serves one peer address.
type Conn struct {
	pc       net.PacketConn
	remote   net.Addr
	isServer bool
	k        keys
	keyLen   int

	peerIdentity  string // authenticated PSK identity (server side)
	cipherSuite   uint16
	forwardSecret bool

	mu       sync.Mutex
	epochSeq [2]uint64 // send seq per epoch
	recvMax  uint64
	recvWin  uint64
	closed   bool
}

func (c *Conn) sendRecord(typ byte, epoch uint16, plain []byte) error {
	c.mu.Lock()
	seq := c.epochSeq[epoch]
	c.epochSeq[epoch]++
	c.mu.Unlock()
	data := plain
	if epoch == 1 {
		var key, iv []byte
		if c.isServer {
			key, iv = c.k.serverKey, c.k.serverIV
		} else {
			key, iv = c.k.clientKey, c.k.clientIV
		}
		explicit := make([]byte, 8)
		binary.BigEndian.PutUint16(explicit[:2], epoch)
		for i := 0; i < 6; i++ {
			explicit[2+i] = byte(seq >> (40 - 8*i))
		}
		nonce := append(append([]byte{}, iv...), explicit...)
		aad := append(append([]byte{}, explicit...), typ)
		aad = append(aad, version...)
		aad = append(aad, byte(len(plain)>>8), byte(len(plain)))
		data = append(explicit, gcm(key).Seal(nil, nonce, plain, aad)...)
	}
	_, err := c.pc.WriteTo(marshalRecord(record{typ: typ, epoch: epoch, seq: seq, data: data}), c.remote)
	return err
}

func (c *Conn) decryptRecord(r record) ([]byte, error) {
	if r.epoch == 0 {
		return r.data, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Replay window (64 packets).
	if r.seq > c.recvMax {
	} else {
		diff := c.recvMax - r.seq
		if diff >= 64 || c.recvWin&(1<<diff) != 0 {
			return nil, errors.New("dtls: replayed record")
		}
	}
	if len(r.data) < 8+16 {
		return nil, errors.New("dtls: short encrypted record")
	}
	explicit, ct := r.data[:8], r.data[8:]
	var key, iv []byte
	if c.isServer {
		key, iv = c.k.clientKey, c.k.clientIV
	} else {
		key, iv = c.k.serverKey, c.k.serverIV
	}
	nonce := append(append([]byte{}, iv...), explicit...)
	plainLen := len(ct) - 16
	// The AEAD additional data uses the record-layer sequence number from
	// the DTLS header (epoch || sequence), independently of the explicit
	// nonce carried in the encrypted record.
	seqNum := make([]byte, 8)
	binary.BigEndian.PutUint16(seqNum[:2], r.epoch)
	for i := 0; i < 6; i++ {
		seqNum[2+i] = byte(r.seq >> (40 - 8*i))
	}
	aad := append(seqNum, r.typ)
	aad = append(aad, version...)
	aad = append(aad, byte(plainLen>>8), byte(plainLen))
	plain, err := gcm(key).Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, err
	}
	// Only authenticated packets may advance the replay window. Otherwise
	// a forged high sequence number could suppress valid records.
	if r.seq > c.recvMax {
		shift := r.seq - c.recvMax
		if shift >= 64 {
			c.recvWin = 1
		} else {
			c.recvWin = c.recvWin<<shift | 1
		}
		c.recvMax = r.seq
	} else {
		c.recvWin |= 1 << (c.recvMax - r.seq)
	}
	return plain, nil
}

// Write sends one application-data record (one datagram).
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.sendRecord(23, 1, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read receives one application-data datagram into p.
func (c *Conn) Read(p []byte) (int, error) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.pc.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		if addr.String() != c.remote.String() {
			continue
		}
		recs, err := parseRecords(buf[:n])
		if err != nil {
			continue
		}
		for _, r := range recs {
			if r.typ == 21 { // alert
				return 0, fmt.Errorf("dtls: alert %v", r.data)
			}
			if r.typ != 23 {
				continue
			}
			plain, err := c.decryptRecord(r)
			if err != nil {
				continue
			}
			return copy(p, plain), nil
		}
	}
}

func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	// close_notify alert, encrypted.
	_ = c.sendRecordLocked(21, 1, []byte{1, 0})
	if p, ok := c.pc.(*peerConn); ok {
		p.close() // release the listener's per-peer state
	}
	return nil
}

func (c *Conn) sendRecordLocked(typ byte, epoch uint16, plain []byte) error {
	// Close holds mu; sendRecord takes it too, so inline a variant
	// by temporarily releasing.
	c.mu.Unlock()
	err := c.sendRecord(typ, epoch, plain)
	c.mu.Lock()
	return err
}

func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// PeerIdentity returns the authenticated PSK identity of the peer
// (server side; empty in certificate mode or on the client).
func (c *Conn) PeerIdentity() string { return c.peerIdentity }

// CipherSuite returns the negotiated cipher suite.
func (c *Conn) CipherSuite() uint16 { return c.cipherSuite }

// ForwardSecret reports whether ECDHE was negotiated.
func (c *Conn) ForwardSecret() bool { return c.forwardSecret }
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}
