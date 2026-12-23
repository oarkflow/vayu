//go:build unix

package vayu

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestUpgradeHelper is the server process for TestZeroDowntimeUpgrade. It
// runs only when re-executed with VAYU_TEST_HELPER=1 (and again as the
// upgraded child).
func TestUpgradeHelper(t *testing.T) {
	if os.Getenv("VAYU_TEST_HELPER") != "1" {
		t.Skip("helper process")
	}
	app := New(Config{DisableStartupMessage: true, Reactor: "goroutine"})
	app.Get("/pid", func(c Ctx) error { return c.SendString(fmt.Sprint(os.Getpid())) })
	app.Get("/slow", func(c Ctx) error {
		time.Sleep(700 * time.Millisecond)
		return c.SendString("slow-done:" + fmt.Sprint(os.Getpid()))
	})
	app.AddHook(Hooks{OnListen: []func(*App, string){func(a *App, addr string) { fmt.Printf("LISTENING %s %d\n", addr, os.Getpid()) }}})
	_ = app.Listen("127.0.0.1:0")
	os.Exit(0)
}

func TestZeroDowntimeUpgrade(t *testing.T) {
	exe, _ := os.Executable()
	cmd := exec.Command(exe, "-test.run=^TestUpgradeHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "VAYU_TEST_HELPER=1")
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "LISTENING ") {
				lines <- sc.Text()
			}
		}
	}()
	var addr string
	var oldPID int
	select {
	case l := <-lines:
		fmt.Sscanf(l, "LISTENING %s %d", &addr, &oldPID)
	case <-time.After(15 * time.Second):
		t.Fatal("helper did not start")
	}
	base := "http://" + addr

	get := func(path string) (string, error) {
		resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Get(base + path)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("status %d", resp.StatusCode)
		}
		return string(b), nil
	}
	if pid, err := get("/pid"); err != nil || pid != fmt.Sprint(oldPID) {
		t.Fatalf("pre-upgrade: %q %v", pid, err)
	}

	// Constant load across the upgrade, plus one slow request that is in
	// flight when the old process starts draining.
	var failures, total atomic.Int32
	pids := sync.Map{}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				total.Add(1)
				pid, err := get("/pid")
				if err != nil {
					failures.Add(1)
					continue
				}
				pids.Store(pid, true)
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	slow := make(chan string, 1)
	go func() {
		s, err := get("/slow")
		if err != nil {
			s = "ERR:" + err.Error()
		}
		slow <- s
	}()
	time.Sleep(150 * time.Millisecond)

	if err := cmd.Process.Signal(syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	var newPID int
	select {
	case l := <-lines:
		var a2 string
		fmt.Sscanf(l, "LISTENING %s %d", &a2, &newPID)
		if a2 != addr {
			t.Fatalf("upgraded process listens on %s, want the inherited %s", a2, addr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("upgraded process never reported listening")
	}
	if newPID == 0 || newPID == oldPID {
		t.Fatalf("expected a new pid, got %d (old %d)", newPID, oldPID)
	}
	defer syscall.Kill(newPID, syscall.SIGKILL)

	if s := <-slow; s != "slow-done:"+fmt.Sprint(oldPID) {
		t.Fatalf("in-flight request was not drained by the old process: %q", s)
	}
	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()
	_, sawNew := pids.Load(fmt.Sprint(newPID))
	if !sawNew {
		t.Error("no request was served by the new process")
	}
	if f := failures.Load(); f != 0 {
		t.Fatalf("%d of %d requests failed during the upgrade", f, total.Load())
	}
	// The old process exits once drained.
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("old process did not exit after draining")
	}
	t.Logf("%d requests, 0 failures; %d -> %d", total.Load(), oldPID, newPID)
}

func TestUpgradeWithoutListenerIsRefused(t *testing.T) {
	if err := New().Upgrade(); err == nil {
		t.Fatal("Upgrade before listening must fail")
	}
}
