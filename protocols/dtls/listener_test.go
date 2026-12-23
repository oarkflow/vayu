package dtls

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"
)

func udpPair(t *testing.T) (*net.UDPConn, bool) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("UDP sockets unavailable here: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc, true
}

func TestListenerServesManyPeersConcurrently(t *testing.T) {
	spc, _ := udpPair(t)
	psk := []byte("0123456789abcdef")
	l := NewListener(spc, Config{Identity: "srv", LookupPSK: func(id string) ([]byte, bool) { return psk, id != "" }})
	defer l.Close()
	go func() { // echo server
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 2048)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					c.Write(append([]byte("echo:"), buf[:n]...))
				}
			}()
		}
	}()
	const peers = 12
	var wg sync.WaitGroup
	errs := make(chan error, peers)
	for i := 0; i < peers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cpc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				errs <- err
				return
			}
			defer cpc.Close()
			conn, err := ClientHandshake(cpc, spc.LocalAddr(), Config{Identity: "dev", Key: psk, HandshakeTimeout: 5 * time.Second})
			if err != nil {
				errs <- err
				return
			}
			msg := []byte{'m', byte('a' + i)}
			conn.Write(msg)
			buf := make([]byte, 64)
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != "echo:"+string(msg) {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("peer failed: %v", err)
	}
}

func TestListenerSpoofedFloodAllocatesNothing(t *testing.T) {
	spc, _ := udpPair(t)
	l := NewListener(spc, Config{Identity: "srv", Key: []byte("0123456789abcdef")})
	defer l.Close()
	atk, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer atk.Close()
	// ClientHellos without a valid cookie and random garbage.
	for i := 0; i < 300; i++ {
		ch := marshalHandshake(1, 0, buildClientHello(make([]byte, 32), nil))
		atk.WriteTo(marshalRecord(record{typ: 22, data: ch}), spc.LocalAddr())
		atk.WriteTo([]byte{byte(i), 1, 2, 3}, spc.LocalAddr())
	}
	time.Sleep(300 * time.Millisecond)
	l.mu.Lock()
	n := len(l.peers)
	l.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d peers allocated for unauthenticated senders", n)
	}
}

func TestListenerMaxPeersAndClose(t *testing.T) {
	spc, _ := udpPair(t)
	psk := []byte("0123456789abcdef")
	l := NewListener(spc, Config{Identity: "srv", MaxPeers: 1, LookupPSK: func(string) ([]byte, bool) { return psk, true }})
	go func() {
		for {
			if _, err := l.Accept(); err != nil {
				return
			}
		}
	}()
	c1, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	c2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer c1.Close()
	defer c2.Close()
	if _, err := ClientHandshake(c1, spc.LocalAddr(), Config{Identity: "a", Key: psk, HandshakeTimeout: 3 * time.Second}); err != nil {
		t.Fatalf("first peer: %v", err)
	}
	if _, err := ClientHandshake(c2, spc.LocalAddr(), Config{Identity: "b", Key: psk, HandshakeTimeout: 700 * time.Millisecond}); err == nil {
		t.Fatal("second peer should be shed once MaxPeers is reached")
	}
	l.Close()
	if _, err := l.Accept(); err == nil {
		t.Fatal("Accept after Close must fail")
	}
}

func TestListenerCertificateMode(t *testing.T) {
	pki := newPKI(t, false, "device.example")
	spc, _ := udpPair(t)
	l := NewListener(spc, Config{Certificates: []tls.Certificate{pki.chain}})
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		c.Write(buf[:n])
	}()
	cpc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer cpc.Close()
	conn, err := ClientHandshake(cpc, spc.LocalAddr(), Config{RootCAs: pki.roots, ServerName: "device.example", HandshakeTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("ping"))
	buf := make([]byte, 16)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("echo: %q %v", buf[:n], err)
	}
}
