package vayu

import (
	"errors"
	"net"
	"os"
)

// ErrUpgradeUnsupported is returned by Upgrade where the platform or the
// active transport cannot hand a listening socket to a new process.
var ErrUpgradeUnsupported = errors.New("vayu: zero-downtime upgrade is not supported here")

const (
	upgradeFDEnv    = "VAYU_UPGRADE_FD"
	upgradeReadyEnv = "VAYU_UPGRADE_READY_FD"
)

// listenTCP opens the primary TCP listener, adopting the socket handed over
// by a parent process during an Upgrade when there is one. The raw listener
// is remembered so a later Upgrade can pass it on (also under TLS, which
// wraps it).
func (a *App) listenTCP(addr string) (net.Listener, error) {
	ln, err := inheritedListener()
	if err != nil {
		return nil, err
	}
	if ln == nil {
		if ln, err = listenBacklog(addr, a.cfg.ListenBacklog, false); err != nil {
			return nil, err
		}
	}
	a.mu.Lock()
	a.upgradeLn = ln
	a.mu.Unlock()
	return ln, nil
}

// signalUpgradeReady tells a parent process that this process is now
// accepting connections, so the parent may start draining. It is a no-op
// unless this process was started by Upgrade.
func signalUpgradeReady() {
	if f := readyFile(); f != nil {
		_, _ = f.Write([]byte{1})
		_ = f.Close()
	}
}

func isUpgradeChild() bool { return os.Getenv(upgradeFDEnv) != "" }
