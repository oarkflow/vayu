package vayu

import (
	"bufio"
	"net"
	"strings"
)

// TCPHandler handles one raw TCP connection.
type TCPHandler func(conn *TCPConn) error

// TCPConn wraps a raw TCP connection with line helpers.
type TCPConn struct {
	net.Conn
	r *bufio.Reader
}

// ReadLine reads one \n-terminated line (trimmed).
func (c *TCPConn) ReadLine() (string, error) {
	line, err := c.r.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

// WriteLine writes a line with \n.
func (c *TCPConn) WriteLine(s string) error {
	_, err := c.Conn.Write([]byte(s + "\n"))
	return err
}

type tcpService struct {
	addr string
	h    TCPHandler
}

// TCP declares a raw TCP service, started when the app listens
// (or immediately via StartTCP).
func (a *App) TCP(addr string, h TCPHandler) *App {
	a.tcpApps = append(a.tcpApps, tcpService{addr, h})
	return a
}

// UDPHandler handles one datagram; reply with conn.WriteTo.
type UDPHandler func(conn *net.UDPConn, addr *net.UDPAddr, data []byte)

type udpService struct {
	addr string
	h    UDPHandler
}

// UDP declares a raw UDP service.
func (a *App) UDP(addr string, h UDPHandler) *App {
	a.udpApps = append(a.udpApps, udpService{addr, h})
	return a
}

func (a *App) startRawServices() {
	// Per-app guard via closing flag check in loops; services are
	// started once per Start call — acceptable for the common case
	// of one listener. Use StartTCP/StartUDP directly for control.
	for _, s := range a.tcpApps {
		_ = a.StartTCP(s.addr, s.h)
	}
	for _, s := range a.udpApps {
		_ = a.StartUDP(s.addr, s.h)
	}
	a.tcpApps = nil
	a.udpApps = nil
}

// StartTCP starts a raw TCP listener (non-blocking).
func (a *App) StartTCP(addr string, h TCPHandler) error {
	if err := a.validateSecurityStartup(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.listeners = append(a.listeners, ln)
	a.mu.Unlock()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if !a.admitConn(conn) {
				conn.Close()
				continue
			}
			a.conns.Add(1)
			go func() {
				defer a.conns.Done()
				defer a.forgetConn(conn)
				defer conn.Close()
				_ = h(&TCPConn{Conn: conn, r: bufio.NewReader(conn)})
			}()
		}
	}()
	return nil
}

// StartUDP starts a raw UDP listener (non-blocking).
func (a *App) StartUDP(addr string, h UDPHandler) error {
	if err := a.validateSecurityStartup(); err != nil {
		return err
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			data := append([]byte{}, buf[:n]...)
			go h(conn, raddr, data)
		}
	}()
	// Close UDP socket on shutdown via a watcher.
	go func() {
		for !a.isClosing() {
			// cheap poll; shutdown is rare
			select {
			default:
			}
			// avoid busy loop
			// (time.Sleep imported via raw sleep helper)
			sleepMs(200)
		}
		_ = conn.Close()
	}()
	return nil
}
