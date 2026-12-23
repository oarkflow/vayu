package mqtt

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzReadPacket(f *testing.F) {
	f.Add([]byte{0x10, 0x0c, 0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 60, 0, 0})
	f.Add([]byte{0x30, 0xff, 0xff, 0xff, 0xff, 0x7f})
	f.Add([]byte{0x82, 0x06, 0, 1, 0, 1, 'a', 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bufio.NewReader(bytes.NewReader(data))
		for i := 0; i < 8; i++ {
			if _, _, err := ReadPacket(r, 1<<20); err != nil {
				return
			}
		}
	})
}

func FuzzReadString(f *testing.F) {
	f.Add([]byte{0, 3, 'a', 'b', 'c'})
	f.Add([]byte{0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		pos := 0
		for i := 0; i < 8; i++ {
			if _, ok := ReadString(data, &pos); !ok {
				return
			}
		}
	})
}
