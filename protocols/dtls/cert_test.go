package dtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

type testPKI struct {
	roots *x509.CertPool
	chain tls.Certificate // leaf + CA
}

func newPKI(t *testing.T, rsaLeaf bool, host string) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	var leafKey any
	var leafPub any
	if rsaLeaf {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		leafKey, leafPub = k, &k.PublicKey
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafKey, leafPub = k, &k.PublicKey
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host},
		DNSNames:  []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return testPKI{roots: pool, chain: tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}
}

func runPair(t *testing.T, srvCfg, cliCfg Config, wrap func(net.PacketConn) net.PacketConn) (*Conn, *Conn, error, error) {
	t.Helper()
	clientPC, serverPC := newPipePair()
	var spc net.PacketConn = serverPC
	if wrap != nil {
		spc = wrap(serverPC)
	}
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ServerHandshake(spc, srvCfg)
		ch <- res{c, err}
	}()
	cli, cerr := ClientHandshake(clientPC, pipeAddr("b"), cliCfg)
	s := <-ch
	return cli, s.c, cerr, s.err
}

func roundTrip(t *testing.T, cli, srv *Conn) {
	t.Helper()
	buf := make([]byte, 512)
	if _, err := cli.Write([]byte("hello over certificate dtls")); err != nil {
		t.Fatal(err)
	}
	n, err := srv.Read(buf)
	if err != nil || string(buf[:n]) != "hello over certificate dtls" {
		t.Fatalf("server read %q %v", buf[:n], err)
	}
	if _, err := srv.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if n, err = cli.Read(buf); err != nil || string(buf[:n]) != "reply" {
		t.Fatalf("client read %q %v", buf[:n], err)
	}
}

func TestDTLSCertificateHandshake(t *testing.T) {
	for _, tc := range []struct {
		name string
		rsa  bool
	}{{"ECDSA", false}, {"RSA", true}} {
		t.Run(tc.name, func(t *testing.T) {
			pki := newPKI(t, tc.rsa, "device.example")
			cli, srv, cerr, serr := runPair(t,
				Config{Certificates: []tls.Certificate{pki.chain}},
				Config{RootCAs: pki.roots, ServerName: "device.example", HandshakeTimeout: 5 * time.Second}, nil)
			if cerr != nil || serr != nil {
				t.Fatalf("handshake: client=%v server=%v", cerr, serr)
			}
			roundTrip(t, cli, srv)
		})
	}
}

func TestDTLSCertificateRejections(t *testing.T) {
	pki := newPKI(t, false, "device.example")
	other := newPKI(t, false, "device.example") // different CA

	t.Run("untrusted CA", func(t *testing.T) {
		_, _, cerr, _ := runPair(t, Config{Certificates: []tls.Certificate{pki.chain}, HandshakeTimeout: 2 * time.Second},
			Config{RootCAs: other.roots, ServerName: "device.example", HandshakeTimeout: 3 * time.Second}, nil)
		if cerr == nil || !strings.Contains(cerr.Error(), "certificate") {
			t.Fatalf("expected certificate error, got %v", cerr)
		}
	})
	t.Run("wrong server name", func(t *testing.T) {
		_, _, cerr, _ := runPair(t, Config{Certificates: []tls.Certificate{pki.chain}, HandshakeTimeout: 2 * time.Second},
			Config{RootCAs: pki.roots, ServerName: "evil.example", HandshakeTimeout: 3 * time.Second}, nil)
		if cerr == nil {
			t.Fatal("hostname mismatch must fail")
		}
	})
	t.Run("insecure skip verify", func(t *testing.T) {
		cli, srv, cerr, serr := runPair(t, Config{Certificates: []tls.Certificate{pki.chain}},
			Config{InsecureSkipVerify: true, HandshakeTimeout: 3 * time.Second}, nil)
		if cerr != nil || serr != nil {
			t.Fatalf("%v %v", cerr, serr)
		}
		roundTrip(t, cli, srv)
	})
	t.Run("tampered ServerKeyExchange signature", func(t *testing.T) {
		_, _, cerr, _ := runPair(t, Config{Certificates: []tls.Certificate{pki.chain}, HandshakeTimeout: 2 * time.Second},
			Config{RootCAs: pki.roots, ServerName: "device.example", HandshakeTimeout: 3 * time.Second},
			func(pc net.PacketConn) net.PacketConn { return &corruptSKE{PacketConn: pc} })
		if cerr == nil {
			t.Fatal("a corrupted signature must be rejected")
		}
	})
}

// corruptSKE flips the last byte of any ServerKeyExchange it sends.
type corruptSKE struct{ net.PacketConn }

func (c *corruptSKE) WriteTo(p []byte, a net.Addr) (int, error) {
	if len(p) > 25 && p[0] == 22 && p[13] == 12 {
		q := append([]byte{}, p...)
		q[len(q)-1] ^= 0xff
		return c.PacketConn.WriteTo(q, a)
	}
	return c.PacketConn.WriteTo(p, a)
}

func TestDTLSFragmentedHandshakeMessage(t *testing.T) {
	// A Certificate message much larger than one datagram.
	pki := newPKI(t, true, "device.example")
	for i := 0; i < 4; i++ { // pad the chain with extra copies of the CA
		pki.chain.Certificate = append(pki.chain.Certificate, pki.chain.Certificate[1])
	}
	var maxRecord int
	cli, srv, cerr, serr := runPair(t, Config{Certificates: []tls.Certificate{pki.chain}},
		Config{RootCAs: pki.roots, ServerName: "device.example", HandshakeTimeout: 5 * time.Second},
		func(pc net.PacketConn) net.PacketConn { return &sizeSpy{PacketConn: pc, max: &maxRecord} })
	if cerr != nil || serr != nil {
		t.Fatalf("handshake: %v %v", cerr, serr)
	}
	if maxRecord > 1200 {
		t.Fatalf("largest datagram was %d bytes; fragmentation did not keep it under the MTU", maxRecord)
	}
	roundTrip(t, cli, srv)
}

type sizeSpy struct {
	net.PacketConn
	max *int
}

func (s *sizeSpy) WriteTo(p []byte, a net.Addr) (int, error) {
	if len(p) > *s.max {
		*s.max = len(p)
	}
	return s.PacketConn.WriteTo(p, a)
}

func TestReassemblerOutOfOrderAndDuplicates(t *testing.T) {
	body := make([]byte, 2500)
	for i := range body {
		body[i] = byte(i)
	}
	frag := func(off, n int) []byte {
		f := make([]byte, 12+n)
		f[0] = 11
		put24(f[1:], len(body))
		f[5] = 3 // message_seq 3
		put24(f[6:], off)
		put24(f[9:], n)
		copy(f[12:], body[off:off+n])
		return f
	}
	r := reassembler{next: 3}
	for _, f := range [][]byte{frag(1000, 1000), frag(0, 1000), frag(0, 1000), frag(2000, 500)} {
		if err := r.add(f); err != nil {
			t.Fatal(err)
		}
	}
	m, ok := r.pop()
	if !ok || m.msgSeq != 3 || len(m.body) != len(body) || string(m.body) != string(body) {
		t.Fatalf("reassembly failed: ok=%v", ok)
	}
	if err := r.add(frag(0, 100)); err != nil { // retransmission of a completed message
		t.Fatal(err)
	}
	if _, ok := r.pop(); ok {
		t.Fatal("old message re-delivered")
	}
	// Oversized and inconsistent fragments are rejected.
	bad := frag(0, 10)
	put24(bad[1:], maxHandshakeMsg+1)
	if err := (&reassembler{next: 3}).add(bad); err == nil {
		t.Fatal("oversized message accepted")
	}
}

func FuzzReassembler(f *testing.F) {
	f.Add([]byte{11, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := reassembler{}
		for i := 0; i < 4; i++ {
			_ = r.add(data)
			r.pop()
		}
		_ = parseHelloExtensions(data, 0)
		_ = parseHelloExtensions(data, len(data)/2)
	})
}
