package vayu

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Cells=-1 must resolve to GOMAXPROCS, not NumCPU: extra cells
// beyond the process parallelism only add parked acceptors.
func TestCellCountAutoIsGOMAXPROCS(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	runtime.GOMAXPROCS(2)
	app := New(Config{Cells: -1})
	if got := app.cellCount(); got != 2 {
		t.Fatalf("Cells=-1 with GOMAXPROCS=2: cellCount=%d, want 2", got)
	}
	if got := New(Config{Cells: 3}).cellCount(); got != 3 {
		t.Fatalf("Cells=3: cellCount=%d, want 3", got)
	}
	if got := New(Config{}).cellCount(); got != 1 {
		t.Fatalf("Cells=0: cellCount=%d, want 1", got)
	}
}

func TestCellsReusePort(t *testing.T) {
	app := New(Config{Cells: 2})
	app.Get("/", func(c Ctx) error { return c.SendString("cell ok") })
	base := startTestApp(t, app)
	for i := 0; i < 5; i++ {
		code, body, _ := doReq(t, "GET", base+"/", "", nil)
		if code != 200 || body != "cell ok" {
			t.Fatalf("cells request %d: %d %q", i, code, body)
		}
	}
	app.mu.Lock()
	n := len(app.listeners)
	app.mu.Unlock()
	if n != 2 {
		t.Fatalf("expected 2 cell listeners, got %d", n)
	}
}

func TestCronParseAndNext(t *testing.T) {
	cs, err := ParseCron("0 9 * * 1") // Mondays 09:00
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-15 is a Tuesday; next Monday 09:00 is 2026-12-21.
	next := cs.Next(time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC))
	if next.Weekday() != time.Monday || next.Hour() != 9 || next.Day() != 21 {
		t.Fatalf("cron next wrong: %v", next)
	}
	cs2, err := ParseCron("*/15 9-17 * * 1-5")
	if err != nil {
		t.Fatal(err)
	}
	next2 := cs2.Next(time.Date(2026, 12, 15, 9, 7, 0, 0, time.UTC))
	if next2.Minute() != 15 {
		t.Fatalf("cron step next wrong: %v", next2)
	}
	if _, err := ParseCron("bad cron"); err == nil {
		t.Fatal("bad cron must error")
	}
	if _, err := ParseCron("99 * * * *"); err == nil {
		t.Fatal("out-of-range cron must error")
	}
}

func TestSchedulerEventQueue(t *testing.T) {
	app := New()
	var intervalHits, eventHits, queueHits int64
	app.Every("tick", 50*time.Millisecond, func(c Ctx) error {
		atomic.AddInt64(&intervalHits, 1)
		return nil
	})
	app.OnEvent("order.placed", func(c Ctx) error {
		atomic.AddInt64(&eventHits, 1)
		return nil
	})
	app.Consume("jobs", func(c Ctx) error {
		atomic.AddInt64(&queueHits, 1)
		return nil
	})
	app.EmitSync("order.placed", Map{"id": 1})
	app.Publish("jobs", Map{"id": 2})
	app.Publish("jobs", Map{"id": 3})
	// Start+shutdown to bound scheduler goroutines.
	base := startTestApp(t, app)
	_ = base
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&intervalHits) >= 2 &&
			atomic.LoadInt64(&eventHits) == 1 &&
			atomic.LoadInt64(&queueHits) == 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("scheduler hits: interval=%d event=%d queue=%d",
		intervalHits, eventHits, queueHits)
}

func TestJournalAndCredentials(t *testing.T) {
	dir := t.TempDir()
	app := New()
	if err := app.EnableJournal(dir); err != nil {
		t.Fatal(err)
	}
	if err := app.OpenCredentialStore(filepath.Join(dir, "creds.json"), "correct horse"); err != nil {
		t.Fatal(err)
	}
	if err := app.SetCredential("stripe", "sk_live_secret"); err != nil {
		t.Fatal(err)
	}
	// Secret must not be plaintext on disk.
	raw, _ := os.ReadFile(filepath.Join(dir, "creds.json"))
	if strings.Contains(string(raw), "sk_live_secret") {
		t.Fatal("credential stored in plaintext!")
	}
	got, err := app.GetCredential("stripe")
	if err != nil || got != "sk_live_secret" {
		t.Fatalf("credential roundtrip: %q %v", got, err)
	}
	// Wrong passphrase must fail.
	app2 := New()
	_ = app2.OpenCredentialStore(filepath.Join(dir, "creds.json"), "wrong")
	if _, err := app2.GetCredential("stripe"); err == nil {
		t.Fatal("wrong passphrase must fail decrypt")
	}

	app.Flow("journaled").Then(func(c Ctx) error { return nil }).
		Respond(200, Map{"ok": true}).On("POST", "/j")
	base := startTestApp(t, app)
	if code, _, _ := doReq(t, "POST", base+"/j", `{}`, nil); code != 200 {
		t.Fatalf("journaled flow: %d", code)
	}
	events, err := app.JournalEvents()
	if err != nil || len(events) != 2 || events[0].Type != "started" || events[1].Type != "finished" {
		t.Fatalf("journal events: %+v %v", events, err)
	}
	inc, err := app.IncompleteExecutions()
	if err != nil || len(inc) != 0 {
		t.Fatalf("incomplete should be empty: %+v %v", inc, err)
	}
}

func TestEditorAndGRPC(t *testing.T) {
	app := New()
	_, err := app.LoadWorkflowJSON([]byte(`{"name":"w",
	  "triggers":[{"type":"http.route","method":"POST","path":"/w"}],
	  "nodes":[{"name":"A","type":"util.noop"}],
	  "edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	app.MountAdmin("/admin")
	app.GRPC("/pkg.Service/Echo", func(c Ctx) error {
		payload, err := c.ReadGRPCMessage()
		if err != nil {
			return err
		}
		return c.SendGRPCMessage(append([]byte("echo:"), payload...))
	})
	base := startTestApp(t, app)
	code, body, hdr := doReq(t, "GET", base+"/admin/ui", "", nil)
	if code != 200 || !strings.Contains(body, "Vayu Workflow Editor") ||
		!strings.Contains(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("editor: %d %q", code, body[:min(80, len(body))])
	}
	// gRPC frame roundtrip over HTTP/1.1.
	frame := EncodeGRPCFrame([]byte("ping"))
	req, _ := http.NewRequest("POST", base+"/pkg.Service/Echo", strings.NewReader(string(frame)))
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	code, body = resp.StatusCode, string(rawBody)
	if code != 200 || resp.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("grpc: %d trailer=%v", code, resp.Trailer)
	}
	payload, err := DecodeGRPCFrame([]byte(body))
	if err != nil || string(payload) != "echo:ping" {
		t.Fatalf("grpc payload: %q %v", payload, err)
	}
}

func TestSendFileStreaming(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.txt")
	content := strings.Repeat("vayu-", 10000)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	app := New()
	app.Get("/file", func(c Ctx) error { return c.SendFile(path) })
	base := startTestApp(t, app)
	code, body, hdr := doReq(t, "GET", base+"/file", "", nil)
	if code != 200 || body != content || !strings.Contains(hdr.Get("Content-Disposition"), "big.txt") {
		t.Fatalf("sendfile: %d len=%d disp=%q", code, len(body), hdr.Get("Content-Disposition"))
	}
}

func TestJSONWorkflowScheduleTrigger(t *testing.T) {
	app := New()
	var hits int64
	app.RegisterNode("custom.count", func(c Ctx) error {
		atomic.AddInt64(&hits, 1)
		return nil
	})
	_, err := app.LoadWorkflowJSON([]byte(`{"name":"ticker",
	  "triggers":[{"type":"schedule.interval","interval_sec":1}],
	  "nodes":[{"name":"Count","type":"custom.count"}],
	  "edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = startTestApp(t, app)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&hits) >= 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("interval-triggered workflow never ran")
}
