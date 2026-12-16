//go:build !vayu_lite

package vayu

import (
	"errors"
	"fmt"
)

// QPACK dynamic table decoder (RFC 9204 §4): encoder-stream
// instructions (set capacity, insert with name reference, insert
// literal, duplicate) and header-block decoding with dynamic /
// post-base references. The encoder side still emits static-table
// blocks; advertised capacity is Config.QPACKCapacity (default 0,
// meaning peers must not use the dynamic table until enabled).

type qpackDecoder struct {
	capacity    int
	entries     [][2]string // oldest first
	dropped     int         // absolute index of entries[0]
	size        int
	insertCount int
}

func qpackEntrySize(e [2]string) int { return len(e[0]) + len(e[1]) + 32 }

func (d *qpackDecoder) insert(e [2]string) {
	d.entries = append(d.entries, e)
	d.size += qpackEntrySize(e)
	d.insertCount++
	for d.size > d.capacity && len(d.entries) > 0 {
		d.size -= qpackEntrySize(d.entries[0])
		d.entries = d.entries[1:]
		d.dropped++
	}
}

func (d *qpackDecoder) atAbsolute(abs int) ([2]string, error) {
	idx := abs - d.dropped
	if idx < 0 || idx >= len(d.entries) {
		return [2]string{}, fmt.Errorf("vayu qpack: dynamic index %d out of range (have %d..%d)",
			abs, d.dropped, d.dropped+len(d.entries)-1)
	}
	return d.entries[idx], nil
}

// HandleEncoderStream processes QPACK encoder instructions.
func (d *qpackDecoder) HandleEncoderStream(buf []byte) error {
	for len(buf) > 0 {
		b := buf[0]
		switch {
		case b&0xe0 == 0x20: // Set Dynamic Table Capacity, 5-bit prefix
			v, n, err := readQPACKPrefixedInt(buf, 5)
			if err != nil {
				return err
			}
			buf = buf[n:]
			d.capacity = int(v)
			for d.size > d.capacity && len(d.entries) > 0 {
				d.size -= qpackEntrySize(d.entries[0])
				d.entries = d.entries[1:]
				d.dropped++
			}
		case b&0x80 != 0: // Insert With Name Reference, T + 6-bit index
			static := b&0x40 != 0
			idx, n, err := readQPACKPrefixedInt(buf, 6)
			if err != nil {
				return err
			}
			buf = buf[n:]
			val, n, err := readQPACKString(buf)
			if err != nil {
				return err
			}
			buf = buf[n:]
			var name string
			if static {
				if int(idx) >= len(qpackStatic) {
					return fmt.Errorf("vayu qpack: static name index %d out of range", idx)
				}
				name = qpackStatic[idx][0]
			} else {
				// Relative index from most recent entry.
				abs := d.insertCount - 1 - int(idx)
				e, err := d.atAbsolute(abs)
				if err != nil {
					return err
				}
				name = e[0]
			}
			d.insert([2]string{name, val})
		case b&0xc0 == 0x40: // Insert With Literal Name: 01 H name-len(5)
			huffman := b&0x20 != 0
			nameLen, n, err := readQPACKPrefixedInt(buf, 5)
			if err != nil {
				return err
			}
			buf = buf[n:]
			if uint64(len(buf)) < nameLen {
				return errors.New("vayu qpack: truncated insert name")
			}
			rawName := buf[:nameLen]
			buf = buf[nameLen:]
			name := string(rawName)
			if huffman {
				dec, err := huffmanDecode(rawName)
				if err != nil {
					return err
				}
				name = string(dec)
			}
			val, n, err := readQPACKString(buf)
			if err != nil {
				return err
			}
			buf = buf[n:]
			d.insert([2]string{name, val})
		case b&0xe0 == 0x00: // Duplicate, 5-bit relative index
			idx, n, err := readQPACKPrefixedInt(buf, 5)
			if err != nil {
				return err
			}
			buf = buf[n:]
			abs := d.insertCount - 1 - int(idx)
			e, err := d.atAbsolute(abs)
			if err != nil {
				return err
			}
			d.insert(e)
		default:
			return fmt.Errorf("vayu qpack: unknown encoder instruction 0x%x", b)
		}
	}
	return nil
}

// decodeBlock decodes a header block using this dynamic table.
func (d *qpackDecoder) decodeBlock(buf []byte) ([][2]string, error) {
	if len(buf) < 2 {
		return nil, errors.New("vayu qpack: block too short")
	}
	encRIC, n, err := readQPACKPrefixedInt(buf, 8)
	if err != nil {
		return nil, err
	}
	buf = buf[n:]
	// Required Insert Count reconstruction (RFC 9204 §4.5.1.1).
	ric := 0
	if encRIC > 0 {
		maxEntries := d.capacity / 32
		fullRange := 2 * maxEntries
		if fullRange == 0 {
			return nil, errors.New("vayu qpack: dynamic reference with zero capacity")
		}
		maxValue := d.insertCount + maxEntries
		maxWrapped := (maxValue / fullRange) * fullRange
		ric = maxWrapped + int(encRIC) - 1
		if ric > maxValue {
			if ric <= fullRange {
				return nil, errors.New("vayu qpack: invalid required insert count")
			}
			ric -= fullRange
		}
		if ric == 0 {
			return nil, errors.New("vayu qpack: invalid required insert count")
		}
	}
	if ric > d.insertCount {
		return nil, fmt.Errorf("vayu qpack: blocked stream (need %d inserts, have %d)",
			ric, d.insertCount)
	}
	if len(buf) == 0 {
		return nil, errors.New("vayu qpack: missing base")
	}
	sign := buf[0]&0x80 != 0
	deltaBase, n, err := readQPACKPrefixedInt(buf, 7)
	if err != nil {
		return nil, err
	}
	buf = buf[n:]
	base := ric + int(deltaBase)
	if sign {
		base = ric - int(deltaBase) - 1
	}
	var out [][2]string
	for len(buf) > 0 {
		b := buf[0]
		switch {
		case b&0x80 != 0: // Indexed
			static := b&0x40 != 0
			idx, n, err := readQPACKPrefixedInt(buf, 6)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			if static {
				if int(idx) >= len(qpackStatic) {
					return out, fmt.Errorf("vayu qpack: static index %d out of range", idx)
				}
				out = append(out, qpackStatic[idx])
			} else {
				e, err := d.atAbsolute(base - int(idx) - 1)
				if err != nil {
					return out, err
				}
				out = append(out, e)
			}
		case b&0xf0 == 0x10: // Indexed, post-base, 4-bit index
			idx, n, err := readQPACKPrefixedInt(buf, 4)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			e, err := d.atAbsolute(base + int(idx))
			if err != nil {
				return out, err
			}
			out = append(out, e)
		case b&0xc0 == 0x40: // Literal with name reference
			static := b&0x10 != 0
			idx, n, err := readQPACKPrefixedInt(buf, 4)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			var name string
			if static {
				if int(idx) >= len(qpackStatic) {
					return out, fmt.Errorf("vayu qpack: static index %d out of range", idx)
				}
				name = qpackStatic[idx][0]
			} else {
				e, err := d.atAbsolute(base - int(idx) - 1)
				if err != nil {
					return out, err
				}
				name = e[0]
			}
			val, n, err := readQPACKString(buf)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			out = append(out, [2]string{name, val})
		case b&0xf0 == 0x00: // Literal with post-base name reference
			idx, n, err := readQPACKPrefixedInt(buf, 3)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			e, err := d.atAbsolute(base + int(idx))
			if err != nil {
				return out, err
			}
			val, n, err := readQPACKString(buf)
			if err != nil {
				return out, err
			}
			buf = buf[n:]
			out = append(out, [2]string{e[0], val})
		case b&0xe0 == 0x20: // Literal with literal name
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
