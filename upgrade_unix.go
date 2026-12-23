//go:build unix

package vayu

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

var (
	adoptOnce  sync.Once
	adoptedLn  net.Listener
	adoptedErr error
	readyOnce  sync.Once
	readyF     *os.File
)

// inheritedListener returns the listener passed by the parent process, or
// nil when this process was not started by Upgrade. It is consumed once.
func inheritedListener() (net.Listener, error) {
	v := os.Getenv(upgradeFDEnv)
	if v == "" {
		return nil, nil
	}
	adoptOnce.Do(func() {
		fd, err := strconv.Atoi(v)
		if err != nil || fd < 3 {
			adoptedErr = fmt.Errorf("vayu: bad %s=%q", upgradeFDEnv, v)
			return
		}
		f := os.NewFile(uintptr(fd), "inherited-listener")
		adoptedLn, adoptedErr = net.FileListener(f)
		_ = f.Close() // FileListener dups the descriptor
	})
	if adoptedErr != nil {
		return nil, adoptedErr
	}
	if adoptedLn == nil {
		return nil, fmt.Errorf("vayu: inherited listener already in use")
	}
	ln := adoptedLn
	adoptedLn = nil
	return ln, nil
}

func readyFile() *os.File {
	readyOnce.Do(func() {
		if v := os.Getenv(upgradeReadyEnv); v != "" {
			if fd, err := strconv.Atoi(v); err == nil && fd >= 3 {
				readyF = os.NewFile(uintptr(fd), "upgrade-ready")
			}
		}
	})
	return readyF
}

// upgradeSignal is the signal that triggers Upgrade from waitShutdown.
var upgradeSignal os.Signal = syscall.SIGUSR2

// Upgrade starts a new copy of the running executable (same arguments and
// environment), hands it the listening socket, and waits until it reports
// that it is accepting. It does not stop this process: on success the
// caller drains it with Shutdown, on error nothing has changed and this
// process keeps serving. SIGUSR2 does all of this when signals are enabled.
//
// The new process must call Listen/ListenTLS (or Start) so it adopts the
// socket. Only the single-listener goroutine transport is supported; the
// reactor and cells engines can instead be rolled with SO_REUSEPORT by
// simply starting the new version beside the old one.
func (a *App) Upgrade() error {
	a.mu.Lock()
	ln := a.upgradeLn
	a.mu.Unlock()
	if ln == nil {
		return fmt.Errorf("%w: no primary TCP listener (reactor/cells transport or not started)", ErrUpgradeUnsupported)
	}
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		return fmt.Errorf("%w: listener is %T", ErrUpgradeUnsupported, ln)
	}
	lf, err := tl.File() // a duplicate descriptor; the original keeps serving
	if err != nil {
		return err
	}
	defer lf.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer rd.Close()

	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), upgradeFDEnv+"=3", upgradeReadyEnv+"=4")
	cmd.ExtraFiles = []*os.File{lf, wr}
	if err := cmd.Start(); err != nil {
		wr.Close()
		return err
	}
	wr.Close() // the child holds the only write end now

	ready := make(chan error, 1)
	go func() {
		b := make([]byte, 1)
		if n, _ := rd.Read(b); n == 1 {
			ready <- nil
			return
		}
		ready <- fmt.Errorf("vayu: upgraded process exited before becoming ready")
	}()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	timeout := a.cfg.UpgradeTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	select {
	case err := <-ready:
		if err != nil {
			return err
		}
		a.Logger().Info("upgrade: new process ready", Map{"pid": cmd.Process.Pid})
		return nil
	case err := <-exited:
		return fmt.Errorf("vayu: upgraded process exited early: %v", err)
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return fmt.Errorf("vayu: upgraded process not ready after %s", timeout)
	}
}
