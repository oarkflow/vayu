package vayu

import (
	"errors"
	"net"
	"os"
)

// ServeListener starts serving HTTP on an existing net.Listener without blocking.
func (a *App) ServeListener(ln net.Listener) error {
	if ln == nil {
		return errors.New("vayu: nil listener")
	}
	// A caller-supplied TCP listener is plain HTTP unless it is a TLS
	// listener; Unix sockets are local and exempt.
	_, isTLS := ln.(interface{ NetListener() net.Listener }) // *tls.listener
	if !isTLS && ln.Addr() != nil && ln.Addr().Network() != "unix" {
		if err := a.checkPlainHTTP(); err != nil {
			return err
		}
	}
	if err := a.startup(); err != nil {
		return err
	}
	a.registerListener(ln)
	go a.acceptLoop(ln, nil)
	return nil
}

// StartUnix binds a Unix domain socket at path (removing a stale socket file if present)
// and begins serving without blocking.
func (a *App) StartUnix(path string, perm os.FileMode) error {
	if path == "" {
		return errors.New("vayu: empty unix socket path")
	}
	if info, err := os.Stat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("vayu: path exists and is not a unix socket: " + path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if perm != 0 {
		if err := os.Chmod(path, perm); err != nil {
			_ = ln.Close()
			return err
		}
	}
	return a.ServeListener(ln)
}

// ListenUnix binds a Unix domain socket at path and blocks until shutdown.
func (a *App) ListenUnix(path string, perm os.FileMode) error {
	if err := a.StartUnix(path, perm); err != nil {
		return err
	}
	a.fireStartup()
	for _, fn := range a.hooks.OnListen {
		fn(a, a.Addr())
	}
	for _, fn := range a.hooks.OnReady {
		fn(a)
	}
	a.waitShutdown()
	return nil
}
