package dtls

import "testing"

func FuzzParseRecords(f *testing.F) {
	f.Add([]byte{22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		recs, err := parseRecords(data)
		if err != nil {
			return
		}
		for _, r := range recs {
			if m, err := parseHandshake(r.data); err == nil {
				_, _ = parseClientHello(m)
			}
		}
	})
}
