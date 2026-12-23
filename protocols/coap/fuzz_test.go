package coap

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte{0x40, 0x01, 0x12, 0x34, 0xb4, 't', 'e', 's', 't', 0xff, 'p'})
	f.Add([]byte{0x48, 0x01, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0xdd, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = Parse(data) })
}
