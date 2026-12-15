package vayu

import "errors"

// Huffman decode (RFC 7541 §5.2): canonical code, EOS symbol must not
// appear, padding must be all ones and shorter than 8 bits.
func huffmanDecode(src []byte) ([]byte, error) {
	var out []byte
	var cur uint32
	var curBits uint8
	for _, b := range src {
		for i := 7; i >= 0; i-- {
			cur = cur<<1 | uint32(b>>i&1)
			curBits++
			if curBits > 30 {
				return nil, errors.New("vayu huffman: code too long")
			}
			// Linear scan is fine for header-sized strings; the table
			// is ordered by symbol, most header bytes match early-ish.
			for sym, e := range huffmanCodes {
				if e.bits == curBits && e.code == cur {
					if sym == 256 {
						return nil, errors.New("vayu huffman: EOS in string")
					}
					out = append(out, byte(sym))
					cur, curBits = 0, 0
					break
				}
			}
		}
	}
	if curBits >= 8 {
		return nil, errors.New("vayu huffman: invalid padding")
	}
	// Remaining bits must be all ones (EOS prefix padding).
	if curBits > 0 && cur != (uint32(1)<<curBits-1) {
		return nil, errors.New("vayu huffman: padding not all ones")
	}
	return out, nil
}

// huffmanEncode encodes a string if it shrinks; returns ok=false if not.
func huffmanEncode(src string) ([]byte, bool) {
	var out []byte
	var cur uint64
	var curBits uint
	for i := 0; i < len(src); i++ {
		e := huffmanCodes[src[i]]
		cur = cur<<e.bits | uint64(e.code)
		curBits += uint(e.bits)
		for curBits >= 8 {
			shift := curBits - 8
			out = append(out, byte(cur>>shift))
			cur &= (uint64(1) << shift) - 1
			curBits = shift
		}
	}
	if curBits > 0 {
		pad := 8 - curBits
		out = append(out, byte(cur<<pad|((uint64(1)<<pad)-1)))
	}
	if len(out) >= len(src) {
		return nil, false
	}
	return out, true
}
