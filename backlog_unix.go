//go:build linux || darwin

package vayu

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// listenBacklog opens a TCP listener with an explicit listen(2)
// backlog. net.Listen offers no backlog knob and inherits the OS
// default queue — on darwin kern.ipc.somaxconn defaults to 128, so a
// burst of >128 simultaneous dials (load tests, deploys, reconnect
// storms) gets connection resets/refusals before Accept ever runs,
// no matter how fast the accept loop is. backlog <= 0 means the
// default (1024); negative means "OS default" and defers to
// net.Listen. The kernel may still cap the queue (somaxconn /
// net.core.somaxconn); raising that sysctl is the operator's lever,
// documented in docs/BENCHMARKS.md. reusePort sets SO_REUSEPORT
// (cells/reactor) in addition to SO_REUSEADDR.
func listenBacklog(addr string, backlog int, reusePort bool) (net.Listener, error) {
	if backlog < 0 {
		if reusePort {
			return reusePortListen(addr)
		}
		return net.Listen("tcp", addr)
	}
	if backlog == 0 {
		backlog = 1024
	}
	if backlog > 65535 {
		backlog = 65535
	}
	ta, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	family := syscall.AF_INET
	var sa syscall.Sockaddr
	ip4 := ta.IP.To4()
	switch {
	case ta.IP == nil:
		// Dual-stack wildcard, like net.Listen("tcp", ":port").
		family = syscall.AF_INET6
		sa = &syscall.SockaddrInet6{Port: ta.Port}
	case ip4 != nil:
		var a [4]byte
		copy(a[:], ip4)
		sa = &syscall.SockaddrInet4{Port: ta.Port, Addr: a}
	default:
		family = syscall.AF_INET6
		var a [16]byte
		copy(a[:], ta.IP.To16())
		sa = &syscall.SockaddrInet6{Port: ta.Port, Addr: a, ZoneId: zoneID(ta.Zone)}
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Listener, error) {
		_ = syscall.Close(fd)
		return nil, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	if reusePort {
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soReusePortValue, 1); err != nil {
			return fail(fmt.Errorf("vayu: SO_REUSEPORT: %w", err))
		}
	}
	if family == syscall.AF_INET6 {
		// Dual-stack: accept IPv4-mapped too (net.Listen behaviour).
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)
	}
	if err := syscall.Bind(fd, sa); err != nil {
		return fail(err)
	}
	if err := syscall.Listen(fd, backlog); err != nil {
		return fail(err)
	}
	f := os.NewFile(uintptr(fd), "vayu-listener")
	ln, err := net.FileListener(f)
	_ = f.Close() // FileListener dups the descriptor
	if err != nil {
		return nil, err
	}
	return ln, nil
}

func zoneID(zone string) uint32 {
	if zone == "" {
		return 0
	}
	if ifi, err := net.InterfaceByName(zone); err == nil {
		return uint32(ifi.Index)
	}
	return 0
}
