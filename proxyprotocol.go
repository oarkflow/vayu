package vayu

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}
	errBadProxy   = errors.New("vayu: invalid PROXY protocol header")
)

type proxyListener struct {
	net.Listener
	trusted map[string]struct{}
	hasList bool
}

// ProxyProtocolListener wraps ln to parse HAProxy PROXY protocol v1 and v2 headers,
// overriding RemoteAddr() with the real client address. If trustedProxies is non-empty,
// only connections from those IPs are parsed for PROXY headers.
func ProxyProtocolListener(ln net.Listener, trustedProxies ...string) net.Listener {
	pl := &proxyListener{Listener: ln}
	if len(trustedProxies) > 0 {
		pl.hasList = true
		pl.trusted = make(map[string]struct{}, len(trustedProxies))
		for _, ip := range trustedProxies {
			pl.trusted[ip] = struct{}{}
		}
	}
	return pl
}

func (l *proxyListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.hasList {
		host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if _, ok := l.trusted[host]; !ok {
			return conn, nil
		}
	}
	return wrapProxyConn(conn), nil
}

type proxyConn struct {
	net.Conn
	br         *bufio.Reader
	remoteAddr net.Addr
	parsed     bool
}

func wrapProxyConn(c net.Conn) net.Conn {
	return &proxyConn{
		Conn:       c,
		br:         bufio.NewReaderSize(c, 512),
		remoteAddr: c.RemoteAddr(),
	}
}

func (p *proxyConn) RemoteAddr() net.Addr {
	p.ensureParsed()
	return p.remoteAddr
}

func (p *proxyConn) Read(b []byte) (int, error) {
	p.ensureParsed()
	return p.br.Read(b)
}

func (p *proxyConn) ensureParsed() {
	if p.parsed {
		return
	}
	p.parsed = true
	_ = p.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer func() { _ = p.Conn.SetReadDeadline(time.Time{}) }()

	peek, err := p.br.Peek(12)
	if err != nil && len(peek) < 6 {
		return
	}
	if bytes.HasPrefix(peek, proxyV2Sig) {
		p.parseV2()
		return
	}
	if bytes.HasPrefix(peek, proxyV1Prefix) {
		p.parseV1()
		return
	}
}

func (p *proxyConn) parseV1() {
	line, err := p.br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.Split(line, " ")
	if len(parts) < 6 {
		return
	}
	ip := net.ParseIP(parts[2])
	port, err := strconv.Atoi(parts[4])
	if ip == nil || err != nil {
		return
	}
	p.remoteAddr = &net.TCPAddr{IP: ip, Port: port}
}

func (p *proxyConn) parseV2() {
	var hdr [16]byte
	if _, err := io.ReadFull(p.br, hdr[:]); err != nil {
		return
	}
	verCmd := hdr[12]
	if verCmd>>4 != 2 {
		return
	}
	fam := hdr[13]
	length := int(binary.BigEndian.Uint16(hdr[14:16]))
	if length < 0 || length > 4096 {
		return
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(p.br, payload); err != nil {
		return
	}
	if verCmd&0x0f != 1 { // LOCAL command
		return
	}
	switch fam >> 4 {
	case 1: // AF_INET
		if len(payload) >= 12 {
			ip := net.IP(append([]byte(nil), payload[0:4]...))
			port := int(binary.BigEndian.Uint16(payload[8:10]))
			p.remoteAddr = &net.TCPAddr{IP: ip, Port: port}
		}
	case 2: // AF_INET6
		if len(payload) >= 36 {
			ip := net.IP(append([]byte(nil), payload[0:16]...))
			port := int(binary.BigEndian.Uint16(payload[32:34]))
			p.remoteAddr = &net.TCPAddr{IP: ip, Port: port}
		}
	}
}
