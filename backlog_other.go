//go:build !linux && !darwin

package vayu

import "net"

// listenBacklog on platforms without a raw-listen path here: the OS
// backlog applies (Config.ListenBacklog is accepted but not honored;
// documented). SO_REUSEPORT goes through the platform helper.
func listenBacklog(addr string, backlog int, reusePort bool) (net.Listener, error) {
	if reusePort {
		return reusePortListen(addr)
	}
	return net.Listen("tcp", addr)
}
