package vayu

import (
	"fmt"
	"runtime"
)

// Cell runtime (phase 2, step 1): SO_REUSEPORT multi-acceptor sharding.
// With Config.Cells > 1 (or -1 for GOMAXPROCS), the kernel load-balances
// new connections across independent acceptor goroutines, removing the
// single accept-queue bottleneck. The full io_uring/epoll reactor with
// shared-nothing state machines is the next step (see STATUS.md);
// handlers and routing are already cell-agnostic.

// cellCount resolves Config.Cells. -1 means GOMAXPROCS, not NumCPU:
// cells beyond the process's actual parallelism only add listeners
// and parked accept goroutines competing for the same cores (a
// GOMAXPROCS=5 server on a 10-core Mac previously ran 10 cells).
func (a *App) cellCount() int {
	if a.cfg.Cells < 0 {
		return runtime.GOMAXPROCS(0)
	}
	if a.cfg.Cells == 0 {
		return 1
	}
	return a.cfg.Cells
}

// startCells starts n reuseport listeners on addr (plaintext HTTP).
func (a *App) startCells(addr string, n int) error {
	// First listener resolves :0 to a real port; the rest join it.
	first, err := listenBacklog(addr, a.cfg.ListenBacklog, true)
	if err != nil {
		return fmt.Errorf("vayu: reuseport listen: %w", err)
	}
	a.registerListener(first)
	a.startAcceptors(first, nil)
	realAddr := first.Addr().String()
	for i := 1; i < n; i++ {
		ln, err := listenBacklog(realAddr, a.cfg.ListenBacklog, true)
		if err != nil {
			return fmt.Errorf("vayu: reuseport cell %d: %w", i, err)
		}
		a.mu.Lock()
		a.listeners = append(a.listeners, ln)
		a.mu.Unlock()
		a.startAcceptors(ln, nil)
	}
	return nil
}
