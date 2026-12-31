package vayu

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ---- Kavach T2: process compartment ----
//
// The worker is a separate process (self-binary re-exec by default)
// speaking length-prefixed JSON frames over pipes:
//
//	host -> worker   {"kind":"init", ...}     isolation to self-apply
//	worker -> host   {"kind":"ready","report":[...],"net":[...]}
//	host -> worker   {"kind":"call","id":N,"tenant":T,"payload":...}
//	worker -> host   {"kind":"fetch"|"kv_get"|"kv_put"|"kv_delete"|
//	                  "log"|"now","id":M,...}   host-cap callbacks
//	host -> worker   {"kind":"host_result","id":M,...}
//	worker -> host   {"kind":"result","id":N,"payload":...| "error":...}
//	host -> worker   {"kind":"shutdown"}
//
// The worker has no ambient authority: no filesystem beyond
// Landlock-granted paths, no sockets (seccomp denies socket/connect;
// with EgressProxy also a private netns with no egress interfaces),
// no credentials (scrubbed env), and every fetch/kv/log goes through
// the host callbacks above, checked against the compartment manifest,
// budgets and labels exactly like T1.
//
// Egress-proxy mode: EgressProxy=true forces a private network
// namespace; worker start FAILS if the netns cannot be created (this
// requirement is never degraded). The worker then physically cannot
// dial out — the host fetches under cap on its behalf.
//
// Isolation honesty: StartWorker returns an error when a requested
// mechanism is unavailable/failed, unless AllowDegradedIsolation is
// set; either way IsolationReport() states enforced vs unavailable
// per mechanism, from the worker's own post-sandbox report.

const (
	workerEnvGuard  = "VAYU_KAVACH_WORKER"
	maxWorkerFrame  = 16 << 20
	workerReadyWait = 10 * time.Second
	workerKillGrace = 2 * time.Second
)

// WorkerHandler is the code running inside a T2 worker. caps is the
// ONLY authority it gets: manifest fetch, namespaced KV, label-checked
// log, coarsened clock.
type WorkerHandler func(ctx context.Context, caps *WorkerCaps, tenant string, payload []byte) ([]byte, error)

// workerInit is sent host->worker before anything else.
type workerInit struct {
	Kind           string          `json:"kind"`
	Compartment    string          `json:"compartment"`
	LandlockPaths  []LandlockPath  `json:"landlock_paths,omitempty"`
	DisableSeccomp bool            `json:"disable_seccomp,omitempty"`
	Namespaces     NamespaceConfig `json:"namespaces"`
	EgressProxy    bool            `json:"egress_proxy,omitempty"`
}

type workerFrame struct {
	Kind    string `json:"kind"`
	ID      uint64 `json:"id,omitempty"`
	Tenant  string `json:"tenant,omitempty"`
	Payload []byte `json:"payload,omitempty"`
	Error   string `json:"error,omitempty"`
	OK      bool   `json:"ok,omitempty"`

	// host-cap callback fields
	Method  string              `json:"method,omitempty"`
	URL     string              `json:"url,omitempty"`
	Headers map[string]string   `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
	Key     string              `json:"key,omitempty"`
	Value   []byte              `json:"value,omitempty"`
	Found   bool                `json:"found,omitempty"`
	Status  int                 `json:"status,omitempty"`
	RespHdr map[string][]string `json:"resp_headers,omitempty"`
	Class   int                 `json:"class,omitempty"`
	Msg     string              `json:"msg,omitempty"`
	NowUnix int64               `json:"now_unix,omitempty"`

	// ready frame
	Report []IsolationEntry `json:"report,omitempty"`
	Net    []string         `json:"net,omitempty"`
	UID    int              `json:"uid,omitempty"`
	PID    int              `json:"pid,omitempty"`
}

func writeFrame(w io.Writer, f *workerFrame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(data) > maxWorkerFrame {
		return fmt.Errorf("vayu: worker frame too large (%d)", len(data))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readFrame(r io.Reader) (*workerFrame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxWorkerFrame {
		return nil, fmt.Errorf("vayu: worker frame too large (%d)", n)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	var f workerFrame
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("vayu: bad worker frame: %w", err)
	}
	return &f, nil
}

// WorkerCaps is the worker-side capability surface. Every method is a
// round-trip to the host, which re-checks manifest/budget/label.
type WorkerCaps struct {
	mu     sync.Mutex
	send   func(*workerFrame) error
	r      io.Reader
	nextID uint64
	tenant string
}

func (wc *WorkerCaps) callback(f *workerFrame) (*workerFrame, error) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	wc.nextID++
	f.ID = wc.nextID
	f.Tenant = wc.tenant
	if err := wc.send(f); err != nil {
		return nil, err
	}
	resp, err := readFrame(wc.r)
	if err != nil {
		return nil, err
	}
	if resp.Kind != "host_result" || resp.ID != f.ID {
		return nil, fmt.Errorf("vayu: worker protocol desync (got %s/%d want host_result/%d)",
			resp.Kind, resp.ID, f.ID)
	}
	if resp.Error != "" {
		return resp, fmt.Errorf("%s", resp.Error)
	}
	return resp, nil
}

// Fetch asks the host to fetch under the compartment manifest.
func (wc *WorkerCaps) Fetch(ctx context.Context, req FetchReq) (FetchResp, error) {
	resp, err := wc.callback(&workerFrame{Kind: "fetch", Method: req.Method,
		URL: req.URL, Headers: req.Headers, Body: req.Body})
	if err != nil {
		return FetchResp{}, err
	}
	return FetchResp{Status: resp.Status, Headers: resp.RespHdr, Body: resp.Body}, nil
}

// KVGet reads the tenant's compartment namespace via the host.
func (wc *WorkerCaps) KVGet(key string) ([]byte, bool, error) {
	resp, err := wc.callback(&workerFrame{Kind: "kv_get", Key: key})
	if err != nil {
		return nil, false, err
	}
	return resp.Value, resp.Found, nil
}

// KVPut writes the tenant's compartment namespace via the host.
func (wc *WorkerCaps) KVPut(key string, value []byte) error {
	_, err := wc.callback(&workerFrame{Kind: "kv_put", Key: key, Value: value})
	return err
}

// KVDelete deletes from the tenant's compartment namespace.
func (wc *WorkerCaps) KVDelete(key string) error {
	_, err := wc.callback(&workerFrame{Kind: "kv_delete", Key: key})
	return err
}

// Log emits a label-checked log line via the host.
func (wc *WorkerCaps) Log(class LabelClass, msg string) error {
	_, err := wc.callback(&workerFrame{Kind: "log", Class: int(class), Msg: msg})
	return err
}

// Now returns the host's coarsened clock.
func (wc *WorkerCaps) Now() time.Time {
	resp, err := wc.callback(&workerFrame{Kind: "now"})
	if err != nil {
		return time.Time{}
	}
	return time.Unix(resp.NowUnix, 0)
}

// MaybeRunCompartmentWorker is called at the top of main(): if this
// process was spawned as a compartment worker it serves handler and
// returns true (main should then exit); otherwise it returns false
// and the app serves normally.
//
//	func main() {
//	    if vayu.MaybeRunCompartmentWorker(handler) { return }
//	    app.Listen(":8080")
//	}
func MaybeRunCompartmentWorker(handler WorkerHandler) bool {
	if os.Getenv(workerEnvGuard) != "1" {
		return false
	}
	_ = RunCompartmentWorker(handler)
	return true
}

// RunCompartmentWorker serves the worker protocol on stdin/stdout.
// It applies the host-requested sandbox to itself before the first
// call and reports exactly what was enforced.
func RunCompartmentWorker(handler WorkerHandler) error {
	in := bufio.NewReader(os.Stdin)
	out := bufio.NewWriter(os.Stdout)
	flushWrite := func(f *workerFrame) error {
		if err := writeFrame(out, f); err != nil {
			return err
		}
		return out.Flush()
	}
	// First frame must be init.
	raw, err := readFrame(in)
	if err != nil {
		return err
	}
	if raw.Kind != "init" {
		return fmt.Errorf("vayu: worker expected init frame, got %q", raw.Kind)
	}
	var init workerInit
	if len(raw.Payload) > 0 {
		if err := json.Unmarshal(raw.Payload, &init); err != nil {
			return err
		}
	}
	// Gather facts BEFORE Landlock/seccomp cut off /sys and sockets.
	netIfaces := platformNetInterfaces()
	entries := platformApplyWorkerSandbox(init)
	ready := &workerFrame{Kind: "ready", OK: true, Report: entries,
		Net: netIfaces, UID: os.Getuid(), PID: os.Getpid()}
	if err := flushWrite(ready); err != nil {
		return err
	}
	for {
		f, err := readFrame(in)
		if err != nil {
			return err // host went away / pipe closed
		}
		switch f.Kind {
		case "shutdown":
			return nil
		case "ping":
			if err := flushWrite(&workerFrame{Kind: "pong", ID: f.ID, OK: true}); err != nil {
				return err
			}
		case "call":
			caps := &WorkerCaps{send: flushWrite, r: in, tenant: f.Tenant}
			payload, herr := func() (out []byte, err error) {
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("worker handler panic: %v", r)
					}
				}()
				return handler(context.Background(), caps, f.Tenant, []byte(f.Payload))
			}()
			resp := &workerFrame{Kind: "result", ID: f.ID, OK: herr == nil}
			if herr != nil {
				resp.Error = herr.Error()
			} else {
				resp.Payload = payload
			}
			if err := flushWrite(resp); err != nil {
				return err
			}
		default:
			if err := flushWrite(&workerFrame{Kind: "result", ID: f.ID,
				Error: "unknown frame kind " + f.Kind}); err != nil {
				return err
			}
		}
	}
}

// --- host side ---

type processCompartmentState struct {
	mu     sync.Mutex
	worker *ProcessWorker
}

// ProcessWorker is a running T2 worker process. Calls are serialised
// (one in-flight call); scale out with multiple compartments/workers.
type ProcessWorker struct {
	comp   *Compartment
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.Reader
	stderr *strings.Builder

	mu       sync.Mutex // serialises calls
	nextID   uint64
	dead     bool
	report   IsolationReport
	cgroupOK func()
	done     chan struct{}
	frames   chan frameRes
}

type frameRes struct {
	f   *workerFrame
	err error
}

// StartWorker spawns (or returns the running) T2 worker.
func (c *Compartment) StartWorker(ctx context.Context) (*ProcessWorker, error) {
	if c.cfg.Tier != TierProcess {
		return nil, fmt.Errorf("vayu: compartment %q is %s, not T2-process", c.name, c.cfg.Tier)
	}
	c.mu.Lock()
	if c.proc == nil {
		c.proc = &processCompartmentState{}
	}
	st := c.proc
	c.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.worker != nil && !st.worker.isDead() {
		return st.worker, nil
	}
	w, err := c.spawnWorker(ctx)
	if err != nil {
		return nil, err
	}
	st.worker = w
	return w, nil
}

func (c *Compartment) spawnWorker(ctx context.Context) (*ProcessWorker, error) {
	cfg := c.cfg
	if cfg.EgressProxy {
		cfg.Namespaces.Net = true // egress-proxy requires the netns
	}
	argv := cfg.WorkerCommand
	if len(argv) == 0 {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		argv = []string{exe}
	}
	cmd := exec.CommandContext(context.Background(), argv[0], argv[1:]...)
	// Scrubbed environment: parent credentials do not enter the worker.
	env := []string{workerEnvGuard + "=1"}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	env = append(env, cfg.WorkerEnv...)
	cmd.Env = env
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, max: 64 << 10}
	attr, spawnEntries, err := platformSpawnAttr(&Compartment{cfg: cfg, name: c.name})
	if err != nil {
		return nil, err
	}
	cmd.SysProcAttr = attr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		// Namespace creation failure lands here (EPERM etc). Loud.
		return nil, fmt.Errorf("vayu: start worker for compartment %q: %w "+
			"(namespaces requested: %+v; unprivileged namespace creation may be disabled, "+
			"or set AllowDegradedIsolation with fewer namespaces)", c.name, err, cfg.Namespaces)
	}
	w := &ProcessWorker{comp: c, cmd: cmd, stdin: stdin, stdout: stdout,
		stderr: &stderr, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(w.done) }()

	init := workerInit{Kind: "init", Compartment: c.name,
		LandlockPaths: cfg.LandlockPaths, DisableSeccomp: cfg.DisableSeccomp,
		Namespaces: cfg.Namespaces, EgressProxy: cfg.EgressProxy}
	initJSON, _ := json.Marshal(init)
	if err := writeFrame(stdin, &workerFrame{Kind: "init", Payload: initJSON}); err != nil {
		w.kill()
		return nil, fmt.Errorf("vayu: worker init write: %w (stderr: %s)", err, stderr.String())
	}
	ready, err := readFrameTimeout(stdout, workerReadyWait)
	if err != nil {
		w.kill()
		return nil, fmt.Errorf("vayu: worker for compartment %q did not become ready: %w (stderr: %s)",
			c.name, err, stderr.String())
	}
	if ready.Kind != "ready" {
		w.kill()
		return nil, fmt.Errorf("vayu: worker sent %q, want ready (stderr: %s)", ready.Kind, stderr.String())
	}

	// Assemble the honest report: spawn-side + worker self-report +
	// cgroup + netns evidence.
	entries := append([]IsolationEntry{}, spawnEntries...)
	// Namespace request becomes "enforced" only on spawn success.
	for i, e := range entries {
		if e.Mechanism == "namespaces" && e.Status == "requested" {
			entries[i].Status = "enforced"
			entries[i].Detail = strings.Replace(e.Detail,
				"(spawn success = applied)", "(clone flags applied at spawn)", 1)
		}
	}
	entries = append(entries, ready.Report...)
	entries = append(entries, IsolationEntry{"worker-identity", "enforced",
		fmt.Sprintf("pid %d (in-namespace) uid %d; scrubbed env", ready.PID, ready.UID)})
	netDetail := fmt.Sprintf("interfaces visible to worker: %v", ready.Net)
	netStatus := "enforced"
	if cfg.Namespaces.Net {
		onlyLo := len(ready.Net) == 0 || (len(ready.Net) == 1 && ready.Net[0] == "lo")
		if onlyLo {
			netDetail += "; no egress interface (egress only via host cap callbacks)"
		} else {
			netStatus = "failed"
			netDetail += "; WARNING: egress interfaces present despite netns request"
		}
	} else if cfg.EgressProxy {
		netStatus = "failed"
	}
	entries = append(entries, IsolationEntry{"netns-egress", netStatus, netDetail})
	cleanup, cgEntries := platformCgroupApply(c, cmd.Process.Pid)
	w.cgroupOK = cleanup
	entries = append(entries, cgEntries...)
	w.report = IsolationReport{Subject: c.name, Tier: TierProcess.String(), Entries: entries}

	// Fail closed on failed/unavailable requested isolation.
	var problems []string
	for _, e := range entries {
		if e.Status == "failed" {
			problems = append(problems, e.Mechanism+": "+e.Detail)
		}
		if e.Status == "unavailable" && (e.Mechanism == "cgroup-memory" || e.Mechanism == "cgroup-cpu") {
			problems = append(problems, e.Mechanism+": "+e.Detail)
		}
	}
	if cfg.EgressProxy && !w.report.Enforced("netns-egress") {
		problems = append(problems, "egress-proxy requires enforced netns-egress")
	}
	if len(problems) > 0 && !cfg.AllowDegradedIsolation {
		w.kill()
		return nil, fmt.Errorf("vayu: worker isolation for compartment %q not fully enforced: %s\n%s",
			c.name, strings.Join(problems, "; "), w.report.String())
	}
	// Persistent reader goroutine: exactly one reader of worker
	// stdout for the worker's lifetime (per-call readers would race).
	w.frames = make(chan frameRes, 64)
	go func() {
		for {
			f, err := readFrame(w.stdout)
			select {
			case w.frames <- frameRes{f, err}:
			case <-w.done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	c.emit("compartment.worker.start", "", c.name,
		map[string]string{"report": w.report.String()})
	return w, nil
}

func readFrameTimeout(r io.Reader, d time.Duration) (*workerFrame, error) {
	type res struct {
		f   *workerFrame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		f, err := readFrame(r)
		ch <- res{f, err}
	}()
	select {
	case v := <-ch:
		return v.f, v.err
	case <-time.After(d):
		return nil, fmt.Errorf("timeout after %s", d)
	}
}

func (w *ProcessWorker) isDead() bool {
	select {
	case <-w.done:
		return true
	default:
		return w.dead
	}
}

func (w *ProcessWorker) kill() {
	w.dead = true
	if w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
	}
	<-w.done
	if w.cgroupOK != nil {
		w.cgroupOK()
	}
}

// IsolationReport returns what was actually enforced for this worker.
func (w *ProcessWorker) IsolationReport() IsolationReport { return w.report }

// PID returns the host-side worker pid.
func (w *ProcessWorker) PID() int {
	if w.cmd.Process == nil {
		return 0
	}
	return w.cmd.Process.Pid
}

// Close shuts the worker down (graceful frame, then kill).
func (w *ProcessWorker) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.isDead() {
		return nil
	}
	_ = writeFrame(w.stdin, &workerFrame{Kind: "shutdown"})
	select {
	case <-w.done:
	case <-time.After(workerKillGrace):
		w.kill()
		return nil
	}
	w.dead = true
	if w.cgroupOK != nil {
		w.cgroupOK()
	}
	w.comp.emit("compartment.worker.stop", "", w.comp.name, nil)
	return nil
}

// CallWorker runs one payload through the compartment's worker under
// tenant budgets. Payload/response are opaque bytes (JSON by
// convention). On timeout the worker is killed (its state is unknown)
// and, if RestartWorker is set, the next call respawns it.
func (c *Compartment) CallWorker(ctx context.Context, tenant string, payload []byte) ([]byte, error) {
	release, err := c.Acquire(ctx, tenant)
	if err != nil {
		return nil, err
	}
	defer release()
	w, err := c.StartWorker(ctx)
	if err != nil {
		return nil, err
	}
	return w.call(ctx, tenant, payload)
}

func (w *ProcessWorker) call(ctx context.Context, tenant string, payload []byte) ([]byte, error) {
	c := w.comp
	if c.cfg.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.CallTimeout)
		defer cancel()
	}
	w.mu.Lock()
	if w.isDead() {
		w.mu.Unlock()
		if !c.cfg.RestartWorker {
			return nil, fmt.Errorf("vayu: worker for compartment %q is dead", c.name)
		}
		nw, err := c.StartWorker(ctx)
		if err != nil {
			return nil, err
		}
		if nw == w {
			return nil, fmt.Errorf("vayu: worker for compartment %q is dead", c.name)
		}
		return nw.call(ctx, tenant, payload)
	}
	defer w.mu.Unlock()
	w.nextID++
	id := w.nextID
	if err := writeFrame(w.stdin, &workerFrame{Kind: "call", ID: id,
		Tenant: tenant, Payload: payload}); err != nil {
		w.kill()
		return nil, fmt.Errorf("vayu: worker call write: %w", err)
	}
	// Read frames until the result; service host-cap callbacks inline.
	for {
		select {
		case <-ctx.Done():
			w.kill()
			return nil, ctx.Err()
		case fr := <-w.frames:
			if fr.err != nil {
				w.kill()
				return nil, fmt.Errorf("vayu: worker died mid-call: %w (stderr: %s)",
					fr.err, w.stderr.String())
			}
			f := fr.f
			switch f.Kind {
			case "result":
				if f.ID != id {
					continue
				}
				if f.Error != "" {
					return nil, fmt.Errorf("vayu: worker handler: %s", f.Error)
				}
				return []byte(f.Payload), nil
			case "fetch", "kv_get", "kv_put", "kv_delete", "log", "now":
				resp := c.serviceHostCallback(ctx, tenant, f)
				if err := writeFrame(w.stdin, resp); err != nil {
					w.kill()
					return nil, fmt.Errorf("vayu: host callback write: %w", err)
				}
			default:
				w.kill()
				return nil, fmt.Errorf("vayu: worker protocol violation: frame %q", f.Kind)
			}
		}
	}
}

// serviceHostCallback checks one worker host-cap request against the
// compartment manifest/budgets/labels. The tenant is the CALL's
// tenant (host-side), never the worker-supplied field.
func (c *Compartment) serviceHostCallback(ctx context.Context, tenant string, f *workerFrame) *workerFrame {
	resp := &workerFrame{Kind: "host_result", ID: f.ID}
	switch f.Kind {
	case "fetch":
		r, err := c.Fetch(ctx, tenant, FetchReq{Method: f.Method, URL: f.URL,
			Headers: f.Headers, Body: f.Body, Timeout: c.cfg.CallTimeout})
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.OK, resp.Status, resp.RespHdr, resp.Body = true, r.Status, r.Headers, r.Body
		}
	case "kv_get":
		v, found, err := c.KVGet(tenant, f.Key)
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.OK, resp.Value, resp.Found = true, v, found
		}
	case "kv_put":
		if err := c.KVPut(tenant, f.Key, f.Value); err != nil {
			resp.Error = err.Error()
		} else {
			resp.OK = true
		}
	case "kv_delete":
		if err := c.KVDelete(tenant, f.Key); err != nil {
			resp.Error = err.Error()
		} else {
			resp.OK = true
		}
	case "log":
		if f.Class < 0 || f.Class > int(LabelRestricted) {
			resp.Error = "invalid label class"
		} else if err := c.Log(tenant, LabelClass(f.Class), f.Msg); err != nil {
			resp.Error = err.Error()
		} else {
			resp.OK = true
		}
	case "now":
		resp.OK, resp.NowUnix = true, c.Now().Unix()
	}
	return resp
}

// StopWorker shuts down the compartment's worker if running.
func (c *Compartment) StopWorker() error {
	c.mu.Lock()
	st := c.proc
	c.mu.Unlock()
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.worker == nil {
		return nil
	}
	err := st.worker.Close()
	st.worker = nil
	return err
}

// limitedWriter caps captured worker stderr.
type limitedWriter struct {
	w   io.Writer
	max int
	n   int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n >= l.max {
		return len(p), nil
	}
	if l.n+len(p) > l.max {
		p = p[:l.max-l.n]
	}
	n, err := l.w.Write(p)
	l.n += n
	return len(p), err
}

// platformProcessReport describes a not-yet-started T2 compartment:
// what would be requested vs what this platform can enforce.
func platformProcessReport(c *Compartment, _ []IsolationEntry) IsolationReport {
	entries := []IsolationEntry{
		{"worker", "not-started", "call StartWorker/CallWorker; report then reflects the running worker"},
	}
	entries = append(entries, platformProbeEntries()...)
	if c.cfg.EgressProxy {
		entries = append(entries, IsolationEntry{"netns-egress", "requested",
			"egress-proxy: private netns required, start fails without it"})
	}
	return IsolationReport{Subject: c.name, Tier: TierProcess.String(), Entries: entries}
}
