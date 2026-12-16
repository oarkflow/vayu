//go:build !vayu_lite

package vayu

import "strings"

// QPACK encoder with dynamic table (RFC 9204 §4): inserts header
// fields into the peer's dynamic table and references them in header
// blocks. Used for HTTP/3 responses when the client advertised a
// non-zero QPACK capacity in SETTINGS.

type qpackEncoder struct {
	capacity    int
	entries     [][2]string
	dropped     int
	size        int
	insertCount int
	pending     []byte // encoder instructions to send on encoder stream
}

func newQPACKEncoder(capacity int) *qpackEncoder {
	e := &qpackEncoder{capacity: capacity}
	if capacity > 0 {
		e.pending = appendQPACKPrefixedInt(e.pending, 5, 0x20, uint64(capacity))
	}
	return e
}

func (e *qpackEncoder) find(name, value string) int {
	for i := len(e.entries) - 1; i >= 0; i-- {
		if e.entries[i][0] == name && e.entries[i][1] == value {
			return e.dropped + i
		}
	}
	return -1
}

func (e *qpackEncoder) insert(entry [2]string) int {
	// Insert With Literal Name instruction.
	e.pending = appendQPACKPrefixedInt(e.pending, 5, 0x40, uint64(len(entry[0])))
	e.pending = append(e.pending, entry[0]...)
	e.pending = appendQPACKString(e.pending, entry[1])
	e.entries = append(e.entries, entry)
	e.size += qpackEntrySize(entry)
	e.insertCount++
	for e.size > e.capacity && len(e.entries) > 0 {
		e.size -= qpackEntrySize(e.entries[0])
		e.entries = e.entries[1:]
		e.dropped++
	}
	return e.insertCount - 1
}

// encode returns (encoderInstructions, headerBlock). Instructions must
// be sent on the encoder stream before the header block is processed.
func (e *qpackEncoder) encode(headers [][2]string) ([]byte, []byte) {
	if e.capacity == 0 {
		return nil, EncodeQPACKHeaders(headers)
	}
	type ref struct {
		abs    int
		static int
		entry  [2]string
	}
	var refs []ref
	maxRIC := 0
	for _, h := range headers {
		name := strings.ToLower(h[0])
		entry := [2]string{name, h[1]}
		// Exact static match wins (no insert needed).
		staticIdx := -1
		for i, s := range qpackStatic {
			if s == entry {
				staticIdx = i
				break
			}
		}
		if staticIdx >= 0 {
			refs = append(refs, ref{abs: -1, static: staticIdx, entry: entry})
			continue
		}
		abs := e.find(name, h[1])
		if abs < 0 {
			if qpackEntrySize(entry) <= e.capacity {
				abs = e.insert(entry)
			}
		}
		if abs >= 0 && abs >= e.dropped {
			refs = append(refs, ref{abs: abs, static: -1, entry: entry})
			if abs+1 > maxRIC {
				maxRIC = abs + 1
			}
		} else {
			refs = append(refs, ref{abs: -2, static: -1, entry: entry})
		}
	}
	ric := maxRIC
	base := e.insertCount
	var block []byte
	if ric == 0 {
		block = append(block, 0x00)
	} else {
		maxEntries := e.capacity / 32
		encRIC := ric%(2*maxEntries) + 1
		block = appendQPACKPrefixedInt(block, 8, 0x00, uint64(encRIC))
	}
	// Sign=0, DeltaBase = base - ric.
	block = appendQPACKPrefixedInt(block, 7, 0x00, uint64(base-ric))
	for _, r := range refs {
		switch {
		case r.static >= 0:
			block = appendQPACKPrefixedInt(block, 6, 0xc0, uint64(r.static))
		case r.abs >= 0:
			rel := base - r.abs - 1
			block = appendQPACKPrefixedInt(block, 6, 0x80, uint64(rel))
		default:
			// Literal with literal name.
			block = appendQPACKPrefixedInt(block, 3, 0x20, uint64(len(r.entry[0])))
			block = append(block, r.entry[0]...)
			block = appendQPACKString(block, r.entry[1])
		}
	}
	instr := e.pending
	e.pending = nil
	return instr, block
}
