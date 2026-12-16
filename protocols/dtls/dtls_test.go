package dtls

import (
	"net"
	"sync"
	"testing"
	"time"
)

// in-memory PacketConn pair (sandbox blocks live UDP).
type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeConn struct {
	addr     pipeAddr
	inbox    chan []byte
	peer     *pipeConn
	mu       sync.Mutex
	deadline time.Time
}

func newPipePair() (*pipeConn, *pipeConn) {
	a := &pipeConn{addr: "a", inbox: make(chan []byte, 64)}
	b := &pipeConn{addr: "b", inbox: make(chan []byte, 64)}
	a.peer, b.peer = b, a
	return a, b
}
func (c *pipeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		timeout = time.After(time.Until(dl))
	}
	select {
	case data := <-c.inbox:
		return copy(p, data), c.peer.addr, nil
	case <-timeout:
		return 0, nil, &net.DNSError{IsTimeout: true}
	}
}
func (c *pipeConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.peer.inbox <- append([]byte{}, p...)
	return len(p), nil
}
func (c *pipeConn) Close() error                  { return nil }
func (c *pipeConn) LocalAddr() net.Addr           { return c.addr }
func (c *pipeConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return nil }

func TestDTLSPSKHandshakeAndData(t *testing.T) {
	clientPC, serverPC := newPipePair()
	key := []byte("0123456789abcdef")
	type result struct {
		conn *Conn
		err  error
	}
	srvCh := make(chan result, 1)
	go func() {
		c, err := ServerHandshake(serverPC, Config{
			Identity: "device-1",
			LookupPSK: func(id string) ([]byte, bool) {
				if id == "device-1" {
					return key, true
				}
				return nil, false
			},
		})
		srvCh <- result{c, err}
	}()
	cli, err := ClientHandshake(clientPC, pipeAddr("b"), Config{Identity: "device-1", Key: key})
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("server handshake: %v", srv.err)
	}
	if _, err := cli.Write([]byte("coap-request")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, err := srv.conn.Read(buf)
	if err != nil || string(buf[:n]) != "coap-request" {
		t.Fatalf("server read %q err %v", buf[:n], err)
	}
	if _, err := srv.conn.Write([]byte("coap-response")); err != nil {
		t.Fatal(err)
	}
	n, err = cli.Read(buf)
	if err != nil || string(buf[:n]) != "coap-response" {
		t.Fatalf("client read %q err %v", buf[:n], err)
	}
}

func TestDTLSPSKWrongKeyRejected(t *testing.T) {
	clientPC, serverPC := newPipePair()
	go func() {
		_, _ = ServerHandshake(serverPC, Config{
			LookupPSK: func(id string) ([]byte, bool) { return []byte("0123456789abcdef"), true },
		})
	}()
	_, err := ClientHandshake(clientPC, pipeAddr("b"), Config{
		Identity: "device-1", Key: []byte("wrong-key-123456"),
		HandshakeTimeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("wrong PSK must not complete handshake")
	}
}
