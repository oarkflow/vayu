//go:build windows

package vayu

import (
	"errors"
	"net"
)

// SO_REUSEPORT cell sharding is not available on Windows; the
// goroutine engine with a single acceptor is used instead.
func reusePortListen(addr string) (net.Listener, error) {
	return nil, errors.New("vayu: SO_REUSEPORT not available on Windows")
}

var _ = net.IPv4len
