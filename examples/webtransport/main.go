// WebTransport over HTTP/3: an echo server using streams and datagrams.
//
// Generate a dev cert (browsers need a trusted one, or Chrome's
// --origin-to-force-quic-on / --ignore-certificate-errors-spki-list flags):
//
//	openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 14 -nodes -subj /CN=localhost
//
// Run: go run ./examples/webtransport
//
// Browser client:
//
//	const wt = new WebTransport("https://localhost:4433/wt");
//	await wt.ready;
//	const s = await wt.createBidirectionalStream();
//	const w = s.writable.getWriter();
//	await w.write(new TextEncoder().encode("hello"));
//	await w.close();
//	const r = s.readable.getReader();
//	console.log(new TextDecoder().decode((await r.read()).value)); // "HELLO"
package main

import (
	"bytes"
	"context"
	"io"
	"log"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New()
	app.Connect("/wt", func(c vayu.Ctx) error {
		sess := c.Ext("webtransport.session").(*vayu.WebTransportSession)
		if err := sess.Accept(); err != nil { // sends the 200 that opens the session
			return err
		}
		// Datagrams: echo each one back.
		sess.OnDatagram = func(b []byte) { _ = sess.SendDatagram(b) }
		// Server-opened unidirectional stream with a greeting.
		if us, err := sess.OpenUniStream(); err == nil {
			us.Write([]byte("welcome"))
			us.Close()
		}
		// Bidirectional streams: echo upper-cased.
		for {
			st, err := sess.AcceptStream(context.Background())
			if err != nil {
				return nil // session ended
			}
			go func() {
				data, _ := io.ReadAll(st)
				st.Write(bytes.ToUpper(data))
				st.Close()
			}()
		}
	})
	log.Println("WebTransport on https://localhost:4433/wt (UDP/QUIC)")
	log.Fatal(app.ListenHTTP3(":4433", "cert.pem", "key.pem"))
}
