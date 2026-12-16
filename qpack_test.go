//go:build !vayu_lite

package vayu

import "testing"

func TestQPACKDynamicTable(t *testing.T) {
	d := &qpackDecoder{capacity: 4096}
	// Encoder stream: set capacity 4096, insert literal x-custom: abc,
	// insert with name ref to static :path (index 1) value /dyn,
	// duplicate most recent.
	var enc []byte
	enc = appendQPACKPrefixedInt(enc, 5, 0x20, 4096)
	// Insert literal name: 01 H=0 name-len 5-bit prefix
	enc = appendQPACKPrefixedInt(enc, 5, 0x40, uint64(len("x-custom")))
	enc = append(enc, "x-custom"...)
	enc = appendQPACKString(enc, "abc")
	// Insert with name ref static index 1 (:path)
	enc = appendQPACKPrefixedInt(enc, 6, 0xc0, 1)
	enc = appendQPACKString(enc, "/dyn")
	// Duplicate relative 0 (most recent)
	enc = appendQPACKPrefixedInt(enc, 5, 0x00, 0)
	if err := d.HandleEncoderStream(enc); err != nil {
		t.Fatal(err)
	}
	if d.insertCount != 3 {
		t.Fatalf("insertCount=%d", d.insertCount)
	}
	// Header block: RIC=3 encoded as 4 (capacity 4096, maxEntries 128,
	// fullRange 256; encRIC = ric+1 for ric<fullRange), sign=0 delta=0
	// => base=3. Indexed dynamic rel 0 => abs 2 (:path /dyn duplicate),
	// rel 2 => abs 0 (x-custom abc), indexed static :method GET.
	block := []byte{0x04, 0x00, 0x80, 0x82, 0xd1}
	headers, err := d.decodeBlock(block)
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{":path", "/dyn"}, {"x-custom", "abc"}, {":method", "GET"}}
	if len(headers) != len(want) {
		t.Fatalf("headers: %v", headers)
	}
	for i := range want {
		if headers[i] != want[i] {
			t.Fatalf("header %d: got %v want %v", i, headers[i], want[i])
		}
	}
	// Post-base indexed: base=1 (RIC enc 2, sign 0 delta 0 => base 1? ric=1)
	// Actually ric=1, base=1, post-base index 1 => abs 2.
	block2 := []byte{0x02, 0x00, 0x11}
	headers, err = d.decodeBlock(block2)
	if err != nil || len(headers) != 1 || headers[0] != [2]string{":path", "/dyn"} {
		t.Fatalf("post-base: %v %v", headers, err)
	}
	// Literal with dynamic name ref: base=3, rel 2 => x-custom, value xyz.
	var block3 []byte
	block3 = append(block3, 0x04, 0x00)
	block3 = appendQPACKPrefixedInt(block3, 4, 0x40, 2)
	block3 = appendQPACKString(block3, "xyz")
	headers, err = d.decodeBlock(block3)
	if err != nil || len(headers) != 1 || headers[0] != [2]string{"x-custom", "xyz"} {
		t.Fatalf("literal dynamic name ref: %v %v", headers, err)
	}
	// Blocked: RIC beyond inserts must error.
	if _, err := d.decodeBlock([]byte{0x0a, 0x00, 0x80}); err == nil {
		t.Fatal("blocked stream must error")
	}
	// Eviction: tiny capacity.
	d2 := &qpackDecoder{capacity: 40}
	d2.insert([2]string{"a", "12345678"}) // size 41 > 40, evicted
	if len(d2.entries) != 0 {
		t.Fatalf("eviction: %v", d2.entries)
	}
}

func TestDatagramFrameCodec(t *testing.T) {
	enc := EncodeQUICFrame(nil, QUICFrame{Type: 0x31, Data: []byte("ping-datagram")})
	frames, err := DecodeQUICFrames(enc)
	if err != nil || len(frames) != 1 || string(frames[0].Data) != "ping-datagram" {
		t.Fatalf("datagram codec: %v %v", frames, err)
	}
}
