//go:build !unix

package vayu

import (
	"net"
	"os"
)

func inheritedListener() (net.Listener, error) { return nil, nil }
func readyFile() *os.File                      { return nil }

// upgradeSignal is nil where there is no suitable signal.
var upgradeSignal os.Signal

// Upgrade is not available on this platform: Windows cannot inherit a
// listening socket this way. Run the new version beside the old one behind
// a load balancer, or use SO_REUSEPORT-style rolling restarts where
// available.
func (a *App) Upgrade() error { return ErrUpgradeUnsupported }
