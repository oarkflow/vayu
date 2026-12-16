//go:build !vayu_lite

package vayu

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"
)

// Fuzz targets for every wire parser. Run:
//   go test -run=NONE -fuzz=FuzzQUICFrames -fuzztime=60s .

func FuzzQUICFrames(f *testing.F) {
	f.Add([]byte{0x01})
	f.Add(EncodeQUICFrame(nil, QUICFrame{Type: QUICFrameCrypto, Data: []byte("hello")}))
	f.Add([]byte{0x08, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeQUICFrames(data) // must never panic
	})
}

func FuzzQUICLongHeader(f *testing.F) {
	f.Add([]byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 0x10})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseQUICLongHeader(data)
		_, _, _ = ReadQUICVarint(data)
	})
}

func FuzzQPACKDecode(f *testing.F) {
	f.Add(EncodeQPACKHeaders([][2]string{{":method", "GET"}, {":path", "/"}}))
	f.Add([]byte{0x00, 0x00, 0xd1})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeQPACKHeaders(data)
		d := &qpackDecoder{capacity: 4096}
		_, _ = d.decodeBlock(data)
		_ = d.HandleEncoderStream(data)
	})
}

func FuzzHuffman(f *testing.F) {
	f.Add([]byte{0xf1, 0xe3, 0xc2, 0xe5})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = huffmanDecode(data)
	})
}

func FuzzExpr(f *testing.F) {
	f.Add("{{ $json.total > 100 }}")
	f.Add("$vars.x == 'a' && !$json.flag")
	f.Fuzz(func(t *testing.T, expr string) {
		app := New()
		c := newCtx(app)
		c.body = []byte(`{"total": 150, "flag": true}`)
		c.Var("x", "a")
		_, _ = EvalCondition(c, expr)
		_, _ = CompileCondition(expr)
	})
}

func FuzzHTTPRequest(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("QUERY /search HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}"))
	f.Add([]byte("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		app := New()
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			_, _ = client.Write(data)
		}()
		br := bufio.NewReader(bytes.NewReader(data))
		_, _, _ = app.readRequest(server, br) // must never panic/hang
	})
}

func FuzzWorkflowJSON(f *testing.F) {
	f.Add([]byte(`{"name":"x","nodes":[],"edges":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		app := New()
		_, _ = app.LoadWorkflowJSON(data)
	})
}
