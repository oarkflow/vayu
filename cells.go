package vayu

import (
	"fmt"
	"runtime"
)

// Cell runtime (phase 2, step 1): SO_REUSEPORT multi-acceptor sharding.
// With Config.Cells > 1 (or -1 for NumCPU), the kernel load-balances
// new connections across independent acceptor goroutines, removing the
// single accept-queue bottleneck. The full io_uring/epoll reactor with
// shared-nothing state machines is the next step (see STATUS.md);
// handlers and routing are already cell-agnostic.

// cellCount resolves Config.Cells.
func (a *App) cellCount() int {
	if a.cfg.Cells < 0 {
		return runtime.NumCPU()
	}
	if a.cfg.Cells == 0 {
		return 1
	}
	return a.cfg.Cells
}

// startCells starts n reuseport listeners on addr (plaintext HTTP).
func (a *App) startCells(addr string, n int) error {
	// First listener resolves :0 to a real port; the rest join it.
	first, err := reusePortListen(addr)
	if err != nil {
		return fmt.Errorf("vayu: reuseport listen: %w", err)
	}
	a.registerListener(first)
	go a.acceptLoop(first, nil)
	realAddr := first.Addr().String()
	for i := 1; i < n; i++ {
		ln, err := reusePortListen(realAddr)
		if err != nil {
			return fmt.Errorf("vayu: reuseport cell %d: %w", i, err)
		}
		a.mu.Lock()
		a.listeners = append(a.listeners, ln)
		a.mu.Unlock()
		go a.acceptLoop(ln, nil)
	}
	return nil
}
