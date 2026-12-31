//go:build !vayu_lite

package vayu

import (
	"crypto/tls"
	"net"
	"testing"
)

// HTTP/3 dispatch must populate ctx.tlsState so TLSState() and
// ClientCertificates() work as they do on HTTP/1.1 and HTTP/2.
func TestH3CtxHasTLSState(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	conn := &quicConnState{
		app:     app,
		remote:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4000},
		tlsConn: tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{}}),
	}
	ctx := conn.buildH3Ctx([][2]string{{":method", "GET"}, {":path", "/"}})
	defer putCtx(ctx)
	if ctx.tlsState == nil {
		t.Fatal("H3 ctx.tlsState is nil")
	}
	if ctx.TLSState() == nil {
		t.Fatal("TLSState() nil over HTTP/3")
	}
	// No client cert presented yet: empty, not a panic.
	if certs := ctx.ClientCertificates(); len(certs) != 0 {
		t.Fatalf("ClientCertificates: %v", certs)
	}
}
