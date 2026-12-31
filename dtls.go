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
// protocols/dtls — no plugin needed. Peers are multiplexed by a
// dtls.Listener (stateless cookie exchange, per-peer goroutines, peer cap)
// and served concurrently. Set cfg.Certificates for certificate mode.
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
	l := dtls.NewListener(pc, cfg)
	defer l.Close()
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		// Each peer is served concurrently; one slow or hostile peer can
		// no longer block the others.
		go func() {
			defer conn.Close()
			serveDTLSConn(conn, dispatch)
		}()
	}
}

// ServeCoAPDTLSPSKPeer is ServeCoAPDTLSPSK with the authenticated peer
// identity (PSK identity, negotiated suite, forward secrecy) passed to
// the handler — per-device authorization needs it. Set
// cfg.EnableECDHEPSK / cfg.RequireECDHEPSK for forward secrecy.
func ServeCoAPDTLSPSKPeer(addr string, cfg DTLSConfig, handler CoAPPeerHandler) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	return serveCoAPDTLSPeer(pc, cfg, handler)
}

// ServeCoAPDTLSGuarded is ServeCoAPDTLSPSKPeer with CoAP dedup +
// per-peer rate limiting (CoAPGuard) in front of the handler.
func ServeCoAPDTLSGuarded(addr string, cfg DTLSConfig, guard *CoAPGuard, handler CoAPPeerHandler) error {
	return ServeCoAPDTLSPSKPeer(addr, cfg, GuardedCoAPPeerHandler(guard, handler))
}

func serveCoAPDTLSPeer(pc net.PacketConn, cfg DTLSConfig, handler CoAPPeerHandler) error {
	l := dtls.NewListener(pc, cfg)
	defer l.Close()
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			defer conn.Close()
			peer := PeerIdentity{
				Identity:      conn.PeerIdentity(),
				RemoteAddr:    conn.RemoteAddr().String(),
				CipherSuite:   conn.CipherSuite(),
				ForwardSecret: conn.ForwardSecret(),
			}
			serveDTLSConn(conn, func(req *coap.Request, remote net.Addr) ([]byte, byte) {
				gr := &CoAPGuardRequest{Type: req.Type, Code: req.Code, MID: req.MID, Token: req.Token, Path: req.Path}
				return handler(peer, gr, req.Payload)
			})
		}()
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

// ServeCoAPDTLS serves CoAP over certificate-authenticated DTLS 1.2
// (TLS_ECDHE_ECDSA/RSA_WITH_AES_128_GCM_SHA256, P-256) using the
// certificates in cfg. There is never a plaintext fallback. Only
// cfg.Certificates is used; client certificates are not supported.
func ServeCoAPDTLS(addr string, cfg *tls.Config, handler CoAPHandler) error {
	if cfg == nil || len(cfg.Certificates) == 0 {
		return errors.New("vayu: CoAP DTLS requires certificate config (or use ServeCoAPDTLSPSK)")
	}
	if cfg.ClientAuth != tls.NoClientCert {
		return errors.New("vayu: DTLS client certificates are not supported")
	}
	return ServeCoAPDTLSPSK(addr, DTLSConfig{Certificates: cfg.Certificates}, handler)
}

var _ = context.Background
