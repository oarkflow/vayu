//go:build !vayu_lite

package vayu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// QUIC / HTTP/3 foundations (phase 4, step 1): wire codecs and key
// derivation implemented from RFC 9000/9001/9114/9204, unit-tested
// against RFC test vectors. The full transport (packet protection
// pipeline, loss recovery, congestion control, connection migration)
// and HTTP/3 server integration build on these pieces; see STATUS.md
// for exactly what remains. Nothing here is exposed as a working
// HTTP/3 server yet — Config HTTP3 still errors clearly.

// ---- QUIC variable-length integers (RFC 9000 §16) ----

// AppendQUICVarint appends a QUIC varint.
func AppendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		b[0] |= 0xc0
		return append(dst, b[:]...)
	}
}

// ReadQUICVarint reads a QUIC varint, returning value and bytes used.
func ReadQUICVarint(buf []byte) (uint64, int, error) {
	if len(buf) == 0 {
		return 0, 0, errors.New("vayu quic: empty varint")
	}
	n := 1 << (buf[0] >> 6)
	if len(buf) < n {
		return 0, 0, errors.New("vayu quic: truncated varint")
	}
	v := uint64(buf[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(buf[i])
	}
	return v, n, nil
}

// ---- Packet headers (RFC 9000 §17) ----

// QUICLongHeader is a parsed long header.
type QUICLongHeader struct {
	Version   uint32
	Type      byte // 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry
	DCID      []byte
	SCID      []byte
	Token     []byte // Initial only
	Length    uint64 // packet number + payload length (not Retry)
	HeaderLen int    // bytes up to and including Length field
}

// ParseQUICLongHeader parses a long-header packet prefix.
func ParseQUICLongHeader(buf []byte) (*QUICLongHeader, error) {
	if len(buf) < 7 {
		return nil, errors.New("vayu quic: packet too short")
	}
	if buf[0]&0x80 == 0 {
		return nil, errors.New("vayu quic: not a long header")
	}
	h := &QUICLongHeader{
		Type:    (buf[0] >> 4) & 0x3,
		Version: binary.BigEndian.Uint32(buf[1:5]),
	}
	pos := 5
	dcidLen := int(buf[pos])
	pos++
	if len(buf) < pos+dcidLen+1 {
		return nil, errors.New("vayu quic: truncated DCID")
	}
	h.DCID = append([]byte{}, buf[pos:pos+dcidLen]...)
	pos += dcidLen
	scidLen := int(buf[pos])
	pos++
	if len(buf) < pos+scidLen {
		return nil, errors.New("vayu quic: truncated SCID")
	}
	h.SCID = append([]byte{}, buf[pos:pos+scidLen]...)
	pos += scidLen
	if h.Type == 0 { // Initial: token
		tokLen, n, err := ReadQUICVarint(buf[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
		if uint64(len(buf)-pos) < tokLen {
			return nil, errors.New("vayu quic: truncated token")
		}
		h.Token = append([]byte{}, buf[pos:pos+int(tokLen)]...)
		pos += int(tokLen)
	}
	if h.Type != 3 { // not Retry: Length field
		length, n, err := ReadQUICVarint(buf[pos:])
		if err != nil {
			return nil, err
		}
		h.Length = length
		pos += n
	}
	h.HeaderLen = pos
	return h, nil
}

// ---- Initial keys (RFC 9001 §5.2) ----

var quicInitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

// QUICInitialSecrets derives client/server Initial secrets from a DCID.
func QUICInitialSecrets(dcid []byte) (client, server []byte, err error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicInitialSalt)
	if err != nil {
		return nil, nil, err
	}
	client, err = hkdfExpandLabel(initialSecret, "client in", 32)
	if err != nil {
		return nil, nil, err
	}
	server, err = hkdfExpandLabel(initialSecret, "server in", 32)
	return client, server, err
}

// hkdfExpandLabel implements TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1)
// as used by QUIC key derivation.
func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func hkdfExpandLabelSuite(secret []byte, label string, length int, suite uint16) ([]byte, error) {
	if suite != 0x1302 {
		return hkdfExpandLabel(secret, label, length)
	}
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0)
	return hkdf.Expand(sha512.New384, secret, string(info), length)
}

// QUICPacketKeys are AEAD + header-protection keys for one direction.
type QUICPacketKeys struct {
	Key   []byte
	IV    []byte // 12 bytes
	HP    []byte // header protection key
	Suite uint16 // 0x1301 AES-128-GCM, 0x1302 AES-256-GCM, 0x1303 ChaCha20-Poly1305
}

// DeriveQUICPacketKeys derives key/iv/hp from a traffic secret.
func DeriveQUICPacketKeys(secret []byte) (*QUICPacketKeys, error) {
	key, err := hkdfExpandLabel(secret, "quic key", 16)
	if err != nil {
		return nil, err
	}
	iv, err := hkdfExpandLabel(secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hp, err := hkdfExpandLabel(secret, "quic hp", 16)
	if err != nil {
		return nil, err
	}
	return &QUICPacketKeys{Key: key, IV: iv, HP: hp}, nil
}

// SealQUICPacket encrypts a packet payload with AES-128-GCM, nonce =
// IV xor packet number (RFC 9001 §5.3). Header protection is applied
// separately by ProtectQUICHeader.
func (k *QUICPacketKeys) nonceFor(packetNumber uint64) []byte {
	nonce := append([]byte{}, k.IV...)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(packetNumber >> (8 * i))
	}
	return nonce
}

func (k *QUICPacketKeys) SealQUICPacket(packetNumber uint64, header, payload []byte) ([]byte, error) {
	if k.Suite == 0x1303 {
		return chachaPolySeal(k.Key, k.nonceFor(packetNumber), payload, header), nil
	}
	block, err := aes.NewCipher(k.Key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := append([]byte{}, k.IV...)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(packetNumber >> (8 * i))
	}
	return gcm.Seal(nil, nonce, payload, header), nil
}

// OpenQUICPacket decrypts a packet payload.
func (k *QUICPacketKeys) OpenQUICPacket(packetNumber uint64, header, ciphertext []byte) ([]byte, error) {
	if k.Suite == 0x1303 {
		return chachaPolyOpen(k.Key, k.nonceFor(packetNumber), ciphertext, header)
	}
	block, err := aes.NewCipher(k.Key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := append([]byte{}, k.IV...)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(packetNumber >> (8 * i))
	}
	return gcm.Open(nil, nonce, ciphertext, header)
}

// QUICHeaderProtectionMask computes the AES header-protection mask from
// a 16-byte sample of the encrypted packet (RFC 9001 §5.4).
func (k *QUICPacketKeys) QUICHeaderProtectionMask(sample []byte) ([]byte, error) {
	if len(sample) < 16 {
		return nil, errors.New("vayu quic: sample too short")
	}
	if k.Suite == 0x1303 {
		return chachaHeaderMask(k.HP, sample), nil
	}
	block, err := aes.NewCipher(k.HP)
	if err != nil {
		return nil, err
	}
	mask := make([]byte, 16)
	block.Encrypt(mask, sample[:16])
	return mask, nil
}

// ---- Frames (RFC 9000 §19, subset) ----

// QUIC frame types.
const (
	QUICFramePadding         = 0x00
	QUICFramePing            = 0x01
	QUICFrameACK             = 0x02
	QUICFrameCrypto          = 0x06
	QUICFrameNewToken        = 0x07
	QUICFrameStreamBase      = 0x08 // 0x08-0x0f with FIN/LEN/OFF bits
	QUICFrameMaxData         = 0x10
	QUICFrameMaxStreamData   = 0x11
	QUICFrameMaxStreamsBidi  = 0x12
	QUICFrameDataBlocked     = 0x14
	QUICFrameConnectionClose = 0x1c
	QUICFrameHandshakeDone   = 0x1e
)

// QUICFrame is a decoded frame (common fields).
type QUICFrame struct {
	Type     uint64
	StreamID uint64 // STREAM, MAX_STREAM_DATA
	Offset   uint64 // CRYPTO, STREAM
	Data     []byte // CRYPTO, STREAM, NEW_TOKEN
	Fin      bool   // STREAM
	Max      uint64 // MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS
	// AckRanges holds [smallest, largest] ranges for ACK frames.
	AckRanges [][2]uint64
}

// EncodeQUICFrame encodes one frame.
func EncodeQUICFrame(dst []byte, f QUICFrame) []byte {
	switch {
	case f.Type == QUICFramePadding || f.Type == QUICFramePing ||
		f.Type == QUICFrameHandshakeDone:
		return append(dst, byte(f.Type))
	case f.Type == QUICFrameCrypto:
		dst = AppendQUICVarint(dst, f.Type)
		dst = AppendQUICVarint(dst, f.Offset)
		dst = AppendQUICVarint(dst, uint64(len(f.Data)))
		return append(dst, f.Data...)
	case f.Type >= QUICFrameStreamBase && f.Type <= 0x0f:
		// Encode with LEN+OFF bits set, FIN from f.Fin.
		t := uint64(0x0e) // STREAM base + OFF + LEN
		if f.Fin {
			t |= 0x01
		}
		dst = AppendQUICVarint(dst, t)
		dst = AppendQUICVarint(dst, f.StreamID)
		dst = AppendQUICVarint(dst, f.Offset)
		dst = AppendQUICVarint(dst, uint64(len(f.Data)))
		return append(dst, f.Data...)
	case f.Type == QUICFrameMaxData || f.Type == QUICFrameMaxStreamsBidi:
		dst = AppendQUICVarint(dst, f.Type)
		return AppendQUICVarint(dst, f.Max)
	case f.Type == QUICFrameMaxStreamData:
		dst = AppendQUICVarint(dst, f.Type)
		dst = AppendQUICVarint(dst, f.StreamID)
		return AppendQUICVarint(dst, f.Max)
	case f.Type == QUICFrameACK:
		dst = AppendQUICVarint(dst, f.Type)
		dst = AppendQUICVarint(dst, f.Max)    // largest acked
		dst = AppendQUICVarint(dst, 0)        // ack delay
		dst = AppendQUICVarint(dst, 0)        // range count
		dst = AppendQUICVarint(dst, f.Offset) // first range (largest-smallest)
		return dst
	case f.Type == 0x31: // DATAGRAM with length
		dst = AppendQUICVarint(dst, f.Type)
		dst = AppendQUICVarint(dst, uint64(len(f.Data)))
		return append(dst, f.Data...)
	case f.Type == 0x1a || f.Type == 0x1b: // PATH_CHALLENGE/RESPONSE
		dst = AppendQUICVarint(dst, f.Type)
		return append(dst, f.Data...)
	default:
		return AppendQUICVarint(dst, f.Type)
	}
}

// DecodeQUICFrames decodes a frame sequence (subset above; unknown
// frames return an error rather than being silently skipped).
func DecodeQUICFrames(buf []byte) ([]QUICFrame, error) {
	var frames []QUICFrame
	for len(buf) > 0 {
		t, n, err := ReadQUICVarint(buf)
		if err != nil {
			return frames, err
		}
		buf = buf[n:]
		f := QUICFrame{Type: t}
		readVar := func() (uint64, error) {
			v, n, err := ReadQUICVarint(buf)
			if err != nil {
				return 0, err
			}
			buf = buf[n:]
			return v, nil
		}
		switch {
		case t == QUICFramePadding || t == QUICFramePing || t == QUICFrameHandshakeDone:
		case t == QUICFrameCrypto:
			if f.Offset, err = readVar(); err != nil {
				return frames, err
			}
			var length uint64
			if length, err = readVar(); err != nil {
				return frames, err
			}
			if uint64(len(buf)) < length {
				return frames, errors.New("vayu quic: truncated CRYPTO frame")
			}
			f.Data = append([]byte{}, buf[:length]...)
			buf = buf[length:]
		case t >= QUICFrameStreamBase && t <= 0x0f:
			f.Fin = t&0x01 != 0
			hasLen := t&0x02 != 0
			hasOff := t&0x04 != 0
			if f.StreamID, err = readVar(); err != nil {
				return frames, err
			}
			if hasOff {
				if f.Offset, err = readVar(); err != nil {
					return frames, err
				}
			}
			if hasLen {
				var length uint64
				if length, err = readVar(); err != nil {
					return frames, err
				}
				if uint64(len(buf)) < length {
					return frames, errors.New("vayu quic: truncated STREAM frame")
				}
				f.Data = append([]byte{}, buf[:length]...)
				buf = buf[length:]
			} else {
				f.Data = append([]byte{}, buf...)
				buf = nil
			}
		case t == QUICFrameMaxData || t == QUICFrameMaxStreamsBidi:
			if f.Max, err = readVar(); err != nil {
				return frames, err
			}
		case t == QUICFrameMaxStreamData:
			if f.StreamID, err = readVar(); err != nil {
				return frames, err
			}
			if f.Max, err = readVar(); err != nil {
				return frames, err
			}
		case t == QUICFrameACK || t == 0x03: // ACK (+ECN)
			// largest, delay, range count, first range, [gap, range]*
			var largest, ranges, firstRange uint64
			if largest, err = readVar(); err != nil {
				return frames, err
			}
			f.Max = largest
			if _, err = readVar(); err != nil { // ack delay
				return frames, err
			}
			if ranges, err = readVar(); err != nil {
				return frames, err
			}
			if firstRange, err = readVar(); err != nil {
				return frames, err
			}
			f.Offset = firstRange
			smallest := largest - firstRange
			f.AckRanges = append(f.AckRanges, [2]uint64{smallest, largest})
			for i := uint64(0); i < ranges; i++ {
				var gap, rangeLen uint64
				if gap, err = readVar(); err != nil {
					return frames, err
				}
				if rangeLen, err = readVar(); err != nil {
					return frames, err
				}
				largest = smallest - gap - 2
				smallest = largest - rangeLen
				f.AckRanges = append(f.AckRanges, [2]uint64{smallest, largest})
			}
			if t == 0x03 {
				for i := 0; i < 3; i++ {
					if _, err = readVar(); err != nil {
						return frames, err
					}
				}
			}
		case t == 0x04: // RESET_STREAM: id, error, final size
			if f.StreamID, err = readVar(); err != nil {
				return frames, err
			}
			if _, err = readVar(); err != nil {
				return frames, err
			}
			if _, err = readVar(); err != nil {
				return frames, err
			}
		case t == 0x05: // STOP_SENDING: id, error
			if f.StreamID, err = readVar(); err != nil {
				return frames, err
			}
			if _, err = readVar(); err != nil {
				return frames, err
			}
		case t == 0x15 || t == 0x16 || t == 0x17: // DATA/STREAM_DATA/STREAMS BLOCKED
			if t == 0x16 {
				if f.StreamID, err = readVar(); err != nil {
					return frames, err
				}
			}
			if f.Max, err = readVar(); err != nil {
				return frames, err
			}
		case t == 0x18: // NEW_CONNECTION_ID: seq, retire, len byte, cid, token 16
			if _, err = readVar(); err != nil {
				return frames, err
			}
			if _, err = readVar(); err != nil {
				return frames, err
			}
			if len(buf) < 1 {
				return frames, errors.New("vayu quic: truncated NEW_CONNECTION_ID")
			}
			cidLen := int(buf[0])
			buf = buf[1:]
			if len(buf) < cidLen+16 {
				return frames, errors.New("vayu quic: truncated NEW_CONNECTION_ID")
			}
			f.Data = append([]byte{}, buf[:cidLen]...)
			buf = buf[cidLen+16:]
		case t == 0x19: // RETIRE_CONNECTION_ID
			if _, err = readVar(); err != nil {
				return frames, err
			}
		case t == 0x1a || t == 0x1b: // PATH_CHALLENGE / RESPONSE: 8 bytes
			if len(buf) < 8 {
				return frames, errors.New("vayu quic: truncated PATH frame")
			}
			f.Data = append([]byte{}, buf[:8]...)
			buf = buf[8:]
		case t == 0x1c || t == 0x1d: // CONNECTION_CLOSE
			if _, err = readVar(); err != nil {
				return frames, err
			}
			if t == 0x1c {
				if _, err = readVar(); err != nil {
					return frames, err
				}
			}
			var reasonLen uint64
			if reasonLen, err = readVar(); err != nil {
				return frames, err
			}
			if uint64(len(buf)) < reasonLen {
				return frames, errors.New("vayu quic: truncated CONNECTION_CLOSE")
			}
			f.Data = append([]byte{}, buf[:reasonLen]...)
			buf = buf[reasonLen:]
		case t == 0x30 || t == 0x31: // DATAGRAM (0x31 has length)
			if t == 0x31 {
				var length uint64
				if length, err = readVar(); err != nil {
					return frames, err
				}
				if uint64(len(buf)) < length {
					return frames, errors.New("vayu quic: truncated DATAGRAM")
				}
				f.Data = append([]byte{}, buf[:length]...)
				buf = buf[length:]
			} else {
				f.Data = append([]byte{}, buf...)
				buf = nil
			}
		case t == QUICFrameNewToken:
			var length uint64
			if length, err = readVar(); err != nil {
				return frames, err
			}
			if uint64(len(buf)) < length {
				return frames, errors.New("vayu quic: truncated NEW_TOKEN")
			}
			f.Data = append([]byte{}, buf[:length]...)
			buf = buf[length:]
		default:
			return frames, fmt.Errorf("vayu quic: unsupported frame type 0x%x", t)
		}
		frames = append(frames, f)
	}
	return frames, nil
}

// ---- HTTP/3 frames (RFC 9114 §7.2, subset) ----

const (
	H3FrameData     = 0x00
	H3FrameHeaders  = 0x01
	H3FrameSettings = 0x04
	H3FrameGoAway   = 0x07
)

// EncodeH3Frame encodes an HTTP/3 frame.
func EncodeH3Frame(dst []byte, frameType uint64, payload []byte) []byte {
	dst = AppendQUICVarint(dst, frameType)
	dst = AppendQUICVarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

// DecodeH3Frame decodes one HTTP/3 frame, returning type, payload, used.
func DecodeH3Frame(buf []byte) (uint64, []byte, int, error) {
	t, n, err := ReadQUICVarint(buf)
	if err != nil {
		return 0, nil, 0, err
	}
	length, m, err := ReadQUICVarint(buf[n:])
	if err != nil {
		return 0, nil, 0, err
	}
	start := n + m
	if uint64(len(buf)-start) < length {
		return 0, nil, 0, errors.New("vayu h3: truncated frame")
	}
	return t, buf[start : start+int(length)], start + int(length), nil
}

// ---- QPACK (RFC 9204, static table + literal encoding) ----

// qpackStatic is the beginning of the QPACK static table (RFC 9204
// Appendix A) — the entries HTTP/3 servers use most. Full table and
// dynamic table are part of the transport phase.
var qpackStatic = [][2]string{
	{":authority", ""}, {":path", "/"}, {"age", "0"},
	{"content-disposition", ""}, {"content-length", "0"},
	{"cookie", ""}, {"date", ""}, {"etag", ""},
	{"if-modified-since", ""}, {"if-none-match", ""},
	{"last-modified", ""}, {"link", ""}, {"location", ""},
	{"referer", ""}, {"set-cookie", ""}, {":method", "CONNECT"},
	{":method", "DELETE"}, {":method", "GET"}, {":method", "HEAD"},
	{":method", "OPTIONS"}, {":method", "POST"}, {":method", "PUT"},
	{":scheme", "http"}, {":scheme", "https"}, {":status", "103"},
	{":status", "200"}, {":status", "304"}, {":status", "404"},
	{":status", "503"}, {"accept", "*/*"},
	{"accept", "application/dns-message"}, {"accept-encoding", "gzip, deflate, br"},
	{"accept-ranges", "bytes"}, {"access-control-allow-headers", "cache-control"},
	{"access-control-allow-origin", "*"}, {"cache-control", "max-age=0"},
	{"cache-control", "max-age=2592000"}, {"cache-control", "max-age=604800"},
	{"cache-control", "no-cache"}, {"cache-control", "no-store"},
	{"cache-control", "public, max-age=31536000"},
	{"content-encoding", "br"}, {"content-encoding", "gzip"},
	{"content-type", "application/dns-message"},
	{"content-type", "application/javascript"},
	{"content-type", "application/json"},
	{"content-type", "application/x-www-form-urlencoded"},
	{"content-type", "image/gif"}, {"content-type", "image/jpeg"},
	{"content-type", "image/png"}, {"content-type", "text/css"},
	{"content-type", "text/html; charset=utf-8"},
	{"content-type", "text/plain"}, {"content-type", "text/plain;charset=utf-8"},
	{"range", "bytes=0-"}, {"strict-transport-security", "max-age=31536000"},
	{"strict-transport-security", "max-age=31536000; includesubdomains"},
	{"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
	{"vary", "accept-encoding"}, {"vary", "origin"},
	{"x-content-type-options", "nosniff"},
	{"x-xss-protection", "1; mode=block"},
	{":status", "100"}, {":status", "204"}, {":status", "206"},
	{":status", "302"}, {":status", "400"}, {":status", "403"},
	{":status", "421"}, {":status", "425"}, {":status", "500"},
	{"accept-language", ""}, {"access-control-allow-credentials", "FALSE"},
	{"access-control-allow-credentials", "TRUE"},
	{"access-control-allow-headers", "*"},
	{"access-control-allow-methods", "get"},
	{"access-control-allow-methods", "get, post, options"},
	{"access-control-expose-headers", "content-length"},
	{"access-control-request-headers", "content-type"},
	{"access-control-request-method", "get"},
	{"access-control-request-method", "post"},
	{"alt-svc", "clear"}, {"authorization", ""},
	{"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none';"},
	{"early-data", "1"}, {"expect-ct", ""}, {"forwarded", ""},
	{"if-range", ""}, {"origin", ""}, {"purpose", "prefetch"},
	{"server", ""}, {"timing-allow-origin", "*"},
	{"upgrade-insecure-requests", "1"}, {"user-agent", ""},
	{"x-forwarded-for", ""}, {"x-frame-options", "deny"},
	{"x-frame-options", "sameorigin"},
}

// appendQPACKPrefixedInt encodes an integer with an N-bit prefix.
func appendQPACKPrefixedInt(dst []byte, prefixBits uint, prefix byte, v uint64) []byte {
	maxPrefix := uint64(1<<prefixBits - 1)
	if v < maxPrefix {
		return append(dst, prefix|byte(v))
	}
	dst = append(dst, prefix|byte(maxPrefix))
	v -= maxPrefix
	for v >= 128 {
		dst = append(dst, byte(v&0x7f)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// qpackMaxInt caps decoded integers so int() conversions never wrap.
const qpackMaxInt = 1<<31 - 1

func readQPACKPrefixedInt(buf []byte, prefixBits uint) (uint64, int, error) {
	if len(buf) == 0 {
		return 0, 0, errors.New("vayu qpack: empty integer")
	}
	maxPrefix := uint64(1<<prefixBits - 1)
	v := uint64(buf[0]) & maxPrefix
	if v < maxPrefix {
		return v, 1, nil
	}
	shift := uint(0)
	pos := 1
	for {
		if pos >= len(buf) {
			return 0, 0, errors.New("vayu qpack: truncated integer")
		}
		b := buf[pos]
		pos++
		// Bound the encoding: callers convert to int and use it as an
		// index/length, so an unbounded varint can wrap negative.
		if shift > 28 {
			return 0, 0, errors.New("vayu qpack: integer too large")
		}
		v += uint64(b&0x7f) << shift
		shift += 7
		if v > qpackMaxInt {
			return 0, 0, errors.New("vayu qpack: integer too large")
		}
		if b&0x80 == 0 {
			break
		}
	}
	return v, pos, nil
}

func appendQPACKString(dst []byte, s string) []byte {
	if enc, ok := huffmanEncode(s); ok {
		dst = appendQPACKPrefixedInt(dst, 7, 0x80, uint64(len(enc)))
		return append(dst, enc...)
	}
	dst = appendQPACKPrefixedInt(dst, 7, 0x00, uint64(len(s)))
	return append(dst, s...)
}

func readQPACKString(buf []byte) (string, int, error) {
	if len(buf) == 0 {
		return "", 0, errors.New("vayu qpack: empty string")
	}
	huffman := buf[0]&0x80 != 0
	length, n, err := readQPACKPrefixedInt(buf, 7)
	if err != nil {
		return "", 0, err
	}
	if uint64(len(buf)-n) < length {
		return "", 0, errors.New("vayu qpack: truncated string")
	}
	raw := buf[n : n+int(length)]
	if huffman {
		dec, err := huffmanDecode(raw)
		if err != nil {
			return "", 0, err
		}
		return string(dec), n + int(length), nil
	}
	return string(raw), n + int(length), nil
}

// EncodeQPACKHeaders encodes a header block: Required Insert Count 0,
// Sign 0 / Delta Base 0 prefix, then indexed static entries where
// possible and literal-with-name-reference / literal otherwise.
func EncodeQPACKHeaders(headers [][2]string) []byte {
	out := []byte{0x00, 0x00} // RIC=0, S=0, DeltaBase=0
	for _, h := range headers {
		name := strings.ToLower(h[0])
		exact, nameIdx := -1, -1
		for i, e := range qpackStatic {
			if e[0] == name {
				if e[1] == h[1] {
					exact = i
					break
				}
				if nameIdx < 0 {
					nameIdx = i
				}
			}
		}
		switch {
		case exact >= 0:
			// Indexed, static: 1 T=1 index(6-bit prefix)
			out = appendQPACKPrefixedInt(out, 6, 0xc0, uint64(exact))
		case nameIdx >= 0:
			// Literal with name ref, static: 01 N=0 T=1 index(4-bit)
			out = appendQPACKPrefixedInt(out, 4, 0x50, uint64(nameIdx))
			out = appendQPACKString(out, h[1])
		default:
			// Literal with literal name: 001 N=0 H=0 name-len(3-bit)
			out = appendQPACKPrefixedInt(out, 3, 0x20, uint64(len(name)))
			out = append(out, name...)
			out = appendQPACKString(out, h[1])
		}
	}
	return out
}

// DecodeQPACKHeaders decodes a header block (static table + literals;
// dynamic table references return an error).
func DecodeQPACKHeaders(buf []byte) ([][2]string, error) {
	if len(buf) < 2 {
		return nil, errors.New("vayu qpack: block too short")
	}
	// Skip Required Insert Count + Sign/DeltaBase prefixed ints.
	_, n, err := readQPACKPrefixedInt(buf, 8)
	if err != nil {
		return nil, err
	}
	buf = buf[n:]
	_, n, err = readQPACKPrefixedInt(buf, 7)
	if err != nil {
		return nil, err
	}
	buf = buf[n:]
	var out [][2]string
	for len(buf) > 0 {
		b := buf[0]
		switch {
		case b&0x80 != 0: // indexed
			if b&0x40 == 0 {
				return out, errors.New("vayu qpack: dynamic table not yet supported")
			}
			idx, n, err := readQPACKPrefixedInt(buf, 6)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			if int(idx) >= len(qpackStatic) {
				return out, fmt.Errorf("vayu qpack: static index %d out of range", idx)
			}
			out = append(out, qpackStatic[idx])
		case b&0xc0 == 0x40: // literal with name reference
			if b&0x10 == 0 {
				return out, errors.New("vayu qpack: dynamic name ref not yet supported")
			}
			idx, n, err := readQPACKPrefixedInt(buf, 4)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			if int(idx) >= len(qpackStatic) {
				return out, fmt.Errorf("vayu qpack: static index %d out of range", idx)
			}
			val, n, err := readQPACKString(buf)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			out = append(out, [2]string{qpackStatic[idx][0], val})
		case b&0xe0 == 0x20: // literal with literal name
			nameLen, n, err := readQPACKPrefixedInt(buf, 3)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			if uint64(len(buf)) < nameLen {
				return out, errors.New("vayu qpack: truncated name")
			}
			name := string(buf[:nameLen])
			buf = buf[nameLen:]
			val, n, err := readQPACKString(buf)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			out = append(out, [2]string{name, val})
		default:
			return out, fmt.Errorf("vayu qpack: unsupported field line prefix 0x%x", b)
		}
	}
	return out, nil
}
