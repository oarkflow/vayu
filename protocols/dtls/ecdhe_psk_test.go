package dtls

import (
	"testing"
	"time"
)

// Kavach P5: ECDHE-PSK forward secrecy + peer identity, and downgrade
// refusal when required.
func TestDTLSECDHEPSKHandshakePeerIdentity(t *testing.T) {
	clientPC, serverPC := newPipePair()
	key := []byte("0123456789abcdef")
	type result struct {
		conn *Conn
		err  error
	}
	srvCh := make(chan result, 1)
	go func() {
		c, err := ServerHandshake(serverPC, Config{
			RequireECDHEPSK: true,
			LookupPSK: func(id string) ([]byte, bool) {
				return key, id == "device-7"
			},
		})
		srvCh <- result{c, err}
	}()
	cli, err := ClientHandshake(clientPC, pipeAddr("b"), Config{
		Identity: "device-7", Key: key, RequireECDHEPSK: true,
	})
	if err != nil {
		t.Fatalf("client ECDHE-PSK handshake: %v", err)
	}
	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("server ECDHE-PSK handshake: %v", srv.err)
	}
	if srv.conn.PeerIdentity() != "device-7" {
		t.Fatalf("peer identity = %q, want device-7", srv.conn.PeerIdentity())
	}
	if srv.conn.CipherSuite() != CipherECDHE_PSK_AES128_GCM_SHA256 || !srv.conn.ForwardSecret() {
		t.Fatalf("server suite=%#x fs=%v", srv.conn.CipherSuite(), srv.conn.ForwardSecret())
	}
	if cli.CipherSuite() != CipherECDHE_PSK_AES128_GCM_SHA256 || !cli.ForwardSecret() {
		t.Fatalf("client suite=%#x fs=%v", cli.CipherSuite(), cli.ForwardSecret())
	}
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := srv.conn.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("server read %q err %v", buf[:n], err)
	}
}

func TestDTLSRequireECDHEPSKRefusesPlainPSKClient(t *testing.T) {
	clientPC, serverPC := newPipePair()
	key := []byte("0123456789abcdef")
	srvErr := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(serverPC, Config{
			RequireECDHEPSK:  true,
			HandshakeTimeout: 2 * time.Second,
			LookupPSK:        func(id string) ([]byte, bool) { return key, true },
		})
		srvErr <- err
	}()
	// Plain-PSK client (ECDHE not enabled) must not complete.
	_, err := ClientHandshake(clientPC, pipeAddr("b"), Config{
		Identity: "device-7", Key: key, HandshakeTimeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("plain PSK client completed against RequireECDHEPSK server")
	}
	if err := <-srvErr; err == nil {
		t.Fatal("server accepted plain PSK despite RequireECDHEPSK")
	}
}
