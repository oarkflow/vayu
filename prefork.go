package vayu

import (
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
)

// ---- Prefork + zero-downtime restart ----
// Prefork spawns worker processes (SO_REUSEPORT cells across
// processes). Parent supervises; SIGHUP rolls workers one by one.
// Set VAYU_WORKER=1 in children (done automatically).
func (a *App) Prefork(addr string, workers int) error {
	if os.Getenv("VAYU_WORKER") == "1" {
		if a.cfg.Cells == 0 {
			a.cfg.Cells = 1
		}
		return a.Listen(addr)
	}
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	spawn := func() (*exec.Cmd, error) {
		cmd := exec.Command(exe, os.Args[1:]...)
		cmd.Env = append(os.Environ(), "VAYU_WORKER=1", "VAYU_ADDR="+addr)
		cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
		return cmd, cmd.Start()
	}
	var children []*exec.Cmd
	for i := 0; i < workers; i++ {
		cmd, err := spawn()
		if err != nil {
			return err
		}
		children = append(children, cmd)
	}
	// Supervise: restart crashed workers; SIGHUP = rolling restart.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	for {
		s := <-sig
		if s == syscall.SIGHUP {
			for i, old := range children {
				cmd, err := spawn()
				if err != nil {
					continue
				}
				children[i] = cmd
				_ = old.Process.Signal(syscall.SIGTERM)
				go old.Wait()
			}
			continue
		}
		for _, c := range children {
			_ = c.Process.Signal(syscall.SIGTERM)
		}
		return nil
	}
}
