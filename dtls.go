//go:build !vayu_lite

package vayu

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/oarkflow/vayu/protocols/coap"
	"github.com/oarkflow/vayu/protocols/dtls"
)

// DTLSConfig is the DTLS 1.2 PSK configuration (protocols/dtls).
type DTLSConfig = dtls.Config

// ServeCoAPDTLSPSK serves CoAP over DTLS 1.2 PSK (RFC 7252 §9.1
// pre-shared-key mode), implemented from scratch in
// protocols/dtls — no plugin needed. One peer association at a
// time; each association serves requests until it closes or idles
// out, then the next handshake is accepted.
func ServeCoAPDTLSPSK(addr string, cfg DTLSConfig, handler CoAPHandler) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	return serveCoAPDTLS(pc, cfg, func(req *coap.Request, remote net.Addr) ([]byte, byte) {
		return handler(req.Path, req.Payload), coap.SuccessCode(req.Code)
	})
}

func serveCoAPDTLS(pc net.PacketConn, cfg DTLSConfig, dispatch func(req *coap.Request, remote net.Addr) ([]byte, byte)) error {
	for {
		conn, err := dtls.ServerHandshake(pc, cfg)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				// An idle listener reaching its handshake deadline is not a
				// fatal socket error. Reset the deadline and accept another peer.
				continue
			}
			return err
		}
		serveDTLSConn(conn, dispatch)
		_ = conn.Close()
	}
}

func serveDTLSConn(conn *dtls.Conn, dispatch func(req *coap.Request, remote net.Addr) ([]byte, byte)) {
	buf := make([]byte, 65535)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		req, ok := coap.Parse(buf[:n])
		if !ok || req.Type > 1 {
			continue
		}
		resp, code := func() (resp []byte, code byte) {
			defer func() {
				if recover() != nil {
					resp, code = nil, 0xa0
				}
			}()
			return dispatch(req, conn.RemoteAddr())
		}()
		_, _ = conn.Write(coap.Response(req, resp, code))
	}
}

// ServeCoAPDTLS is the certificate-DTLS entry point. Certificate
// DTLS is not bundled (zero-dep); use ServeCoAPDTLSPSK for PSK
// mode, or register a DTLS plugin transport for certificates.
// No silent plaintext fallback, ever.
func ServeCoAPDTLS(addr string, cfg *tls.Config, handler CoAPHandler) error {
	if cfg == nil || len(cfg.Certificates) == 0 {
		return errors.New("vayu: CoAP DTLS requires certificate config (or use ServeCoAPDTLSPSK)")
	}
	if t, ok := lookupTransport("dtls"); ok {
		_ = t
		return errors.New("vayu: dtls transport registered; use it via Config.Transport")
	}
	if _, err := net.ResolveUDPAddr("udp", addr); err != nil {
		return err
	}
	return errors.New("vayu: certificate DTLS not bundled (zero-dep); use ServeCoAPDTLSPSK or register dtls transport plugin")
}

var _ = context.Background
