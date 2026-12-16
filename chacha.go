//go:build !vayu_lite

package vayu

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// Pure-Go ChaCha20-Poly1305 (RFC 8439), implemented from scratch to
// keep the zero-dependency constraint while supporting the QUIC
// TLS_CHACHA20_POLY1305_SHA256 cipher suite (RFC 9001 §5.4.4).

func chachaQuarterRound(x *[16]uint32, a, b, c, d int) {
	x[a] += x[b]
	x[d] ^= x[a]
	x[d] = bits.RotateLeft32(x[d], 16)
	x[c] += x[d]
	x[b] ^= x[c]
	x[b] = bits.RotateLeft32(x[b], 12)
	x[a] += x[b]
	x[d] ^= x[a]
	x[d] = bits.RotateLeft32(x[d], 8)
	x[c] += x[d]
	x[b] ^= x[c]
	x[b] = bits.RotateLeft32(x[b], 7)
}

func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	var state [16]uint32
	state[0] = 0x61707865
	state[1] = 0x3320646e
	state[2] = 0x79622d32
	state[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		state[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	state[12] = counter
	for i := 0; i < 3; i++ {
		state[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	work := state
	for i := 0; i < 10; i++ {
		chachaQuarterRound(&work, 0, 4, 8, 12)
		chachaQuarterRound(&work, 1, 5, 9, 13)
		chachaQuarterRound(&work, 2, 6, 10, 14)
		chachaQuarterRound(&work, 3, 7, 11, 15)
		chachaQuarterRound(&work, 0, 5, 10, 15)
		chachaQuarterRound(&work, 1, 6, 11, 12)
		chachaQuarterRound(&work, 2, 7, 8, 13)
		chachaQuarterRound(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], work[i]+state[i])
	}
	return out
}

func chachaXOR(key []byte, counter uint32, nonce, in []byte) []byte {
	out := make([]byte, len(in))
	for i := 0; i < len(in); i += 64 {
		block := chachaBlock(key, counter, nonce)
		counter++
		for j := 0; j < 64 && i+j < len(in); j++ {
			out[i+j] = in[i+j] ^ block[j]
		}
	}
	return out
}

// Poly1305 one-time authenticator (RFC 8439 §2.5), 26-bit limbs.
type poly1305 struct {
	r   [5]uint32
	h   [5]uint32
	pad [4]uint32
}

func newPoly1305(key []byte) *poly1305 {
	t := func(i int) uint32 { return binary.LittleEndian.Uint32(key[i*4:]) }
	p := &poly1305{}
	// r clamped
	p.r[0] = t(0) & 0x3ffffff
	p.r[1] = ((t(0) >> 26) | (t(1) << 6)) & 0x3ffff03
	p.r[2] = ((t(1) >> 20) | (t(2) << 12)) & 0x3ffc0ff
	p.r[3] = ((t(2) >> 14) | (t(3) << 18)) & 0x3f03fff
	p.r[4] = (t(3) >> 8) & 0x00fffff
	p.pad[0], p.pad[1], p.pad[2], p.pad[3] = t(4), t(5), t(6), t(7)
	return p
}

func (p *poly1305) block(b []byte, final bool) {
	// Load 16 bytes (pad with 1 then zeros if partial) into h.
	var buf [17]byte
	copy(buf[:], b)
	if !final {
		buf[16] = 1
	} else {
		buf[len(b)] = 1
	}
	t := func(i int) uint32 { return binary.LittleEndian.Uint32(buf[i*4:]) }
	p.h[0] += t(0) & 0x3ffffff
	p.h[1] += ((t(0) >> 26) | (t(1) << 6)) & 0x3ffffff
	p.h[2] += ((t(1) >> 20) | (t(2) << 12)) & 0x3ffffff
	p.h[3] += ((t(2) >> 14) | (t(3) << 18)) & 0x3ffffff
	p.h[4] += (t(3) >> 8) | (uint32(buf[16]) << 24)

	s := [5]uint32{p.r[1] * 5, p.r[2] * 5, p.r[3] * 5, p.r[4] * 5, 0}
	var d [5]uint64
	for i := 0; i < 5; i++ {
		var acc uint64
		for j := 0; j <= i; j++ {
			acc += uint64(p.h[j]) * uint64(p.r[i-j])
		}
		for j := i + 1; j < 5; j++ {
			acc += uint64(p.h[j]) * uint64(s[i+5-j-1])
		}
		d[i] = acc
	}
	// Partial reduction.
	var c uint64
	for i := 0; i < 5; i++ {
		c = d[i] >> 26
		p.h[i] = uint32(d[i]) & 0x3ffffff
		if i < 4 {
			d[i+1] += c
		} else {
			p.h[0] += uint32(c * 5)
			c = uint64(p.h[0] >> 26)
			p.h[0] &= 0x3ffffff
			p.h[1] += uint32(c)
		}
	}
}

func (p *poly1305) sum() [16]byte {
	// Full carry.
	var c uint32
	for i := 0; i < 4; i++ {
		c = p.h[i] >> 26
		p.h[i] &= 0x3ffffff
		p.h[i+1] += c
	}
	c = p.h[4] >> 26
	p.h[4] &= 0x3ffffff
	p.h[0] += c * 5
	c = p.h[0] >> 26
	p.h[0] &= 0x3ffffff
	p.h[1] += c

	// Compute h + -p2^130-5 selection: g = h + 5 - 2^130.
	var g [5]uint32
	c = 0
	for i := 0; i < 5; i++ {
		var v uint64
		if i == 0 {
			v = uint64(p.h[0]) + 5
		} else if i == 4 {
			v = uint64(p.h[4]) + uint64(c) - (1 << 26)
		} else {
			v = uint64(p.h[i]) + uint64(c)
		}
		g[i] = uint32(v) & 0x3ffffff
		c = uint32(v >> 26)
		if i == 4 {
			// c==0 (borrow) means h < p; select h.
			if v&(1<<63) != 0 {
				g = p.h
			}
		}
	}
	// Serialize g (26-bit limbs -> 128 bits) + pad.
	var limbs [5]uint32
	limbs = g
	words := [4]uint32{
		limbs[0] | (limbs[1] << 26),
		(limbs[1] >> 6) | (limbs[2] << 20),
		(limbs[2] >> 12) | (limbs[3] << 14),
		(limbs[3] >> 18) | (limbs[4] << 8),
	}
	var out [16]byte
	var carry uint64
	for i := 0; i < 4; i++ {
		v := uint64(words[i]) + uint64(p.pad[i]) + carry
		binary.LittleEndian.PutUint32(out[i*4:], uint32(v))
		carry = v >> 32
	}
	return out
}

func poly1305MAC(msg, key []byte) [16]byte {
	p := newPoly1305(key)
	for len(msg) >= 16 {
		p.block(msg[:16], false)
		msg = msg[16:]
	}
	if len(msg) > 0 {
		p.block(msg, true)
	}
	return p.sum()
}

// chachaPolySeal encrypts and authenticates (RFC 8439 §2.8).
func chachaPolySeal(key, nonce, plaintext, aad []byte) []byte {
	polyKey := chachaBlock(key, 0, nonce)
	ciphertext := chachaXOR(key, 1, nonce, plaintext)
	macData := make([]byte, 0, len(aad)+len(ciphertext)+32)
	macData = append(macData, aad...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	macData = append(macData, ciphertext...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ciphertext)))
	macData = append(macData, lens[:]...)
	tag := poly1305MAC(macData, polyKey[:32])
	return append(ciphertext, tag[:]...)
}

func chachaPolyOpen(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, errors.New("vayu: chacha20poly1305 ciphertext too short")
	}
	body := ciphertext[:len(ciphertext)-16]
	tag := ciphertext[len(ciphertext)-16:]
	polyKey := chachaBlock(key, 0, nonce)
	macData := make([]byte, 0, len(aad)+len(body)+32)
	macData = append(macData, aad...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	macData = append(macData, body...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(body)))
	macData = append(macData, lens[:]...)
	expected := poly1305MAC(macData, polyKey[:32])
	var diff byte
	for i := 0; i < 16; i++ {
		diff |= expected[i] ^ tag[i]
	}
	if diff != 0 {
		return nil, errors.New("vayu: chacha20poly1305 authentication failed")
	}
	return chachaXOR(key, 1, nonce, body), nil
}

// chachaHeaderMask: RFC 9001 §5.4.4 — counter = sample[0:4] LE,
// nonce = sample[4:16], mask = ChaCha20 block first 5 bytes.
func chachaHeaderMask(hpKey, sample []byte) []byte {
	counter := binary.LittleEndian.Uint32(sample[0:4])
	block := chachaBlock(hpKey, counter, sample[4:16])
	return block[:5]
}
