package vayu

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// ---- Kavach: self-sandbox, admin listener, signed config ----
//
// Self-sandbox: after listen, the main process drops its own
// authority (no_new_privs, Landlock read-only binary/config + data
// dir, rlimits). Audit mode first: report what WOULD be applied,
// change nothing. Enforce is irreversible for the process lifetime.
// Plain Listen is never affected: sandboxing happens only via
// SelfSandbox / ListenSandboxed, explicitly configured.
//
// Admin: separate mTLS + capability listener, isolated from the
// data-plane engine (stdlib http.Server; admin traffic is not the
// lean path). Client certs are required unless explicitly waived,
// and every request must pass the cap check.
//
// Signed config: reload accepts only Ed25519-signed bundles, verified
// before apply, with anti-rollback versioning and ledger events.

// SandboxMode selects audit vs enforce.
type SandboxMode uint8

const (
	// SandboxAudit reports what would be applied; changes nothing.
	SandboxAudit SandboxMode = iota
	// SandboxEnforce applies the sandbox (irreversible).
	SandboxEnforce
)

// SelfSandboxConfig configures main-process self-sandboxing.
type SelfSandboxConfig struct {
	Mode SandboxMode
	// ReadOnlyPaths: config files/dirs the server may still read.
	// The binary path is always added read-only.
	ReadOnlyPaths []string
	// DataDir is writable (store, uploads, journals).
	DataDir string
	// ReadWritePaths are additional writable paths.
	ReadWritePaths []string
	// Rlimits (0 = leave unchanged).
	MaxOpenFiles     int
	MaxFileSizeBytes int64
	CPUSeconds       int
	MaxProcesses     int
	// Seccomp installs the server syscall allowlist (Linux,
	// experimental, opt-in: reactor/protocol mixes vary; audit and
	// test before enforcing in production).
	Seccomp bool
	// AllowDegraded: enforce-mode failures are reported but not
	// returned as errors. Default false = fail closed.
	AllowDegraded bool
	// Sink receives the sandbox report as a security event.
	Sink SecurityEventSink
}

// SelfSandbox audits or enforces main-process self-sandboxing and
// returns the honest report. Audit changes nothing. Enforce is
// irreversible; call it AFTER listeners are bound (ListenSandboxed
// does this for you).
func (a *App) SelfSandbox(cfg SelfSandboxConfig) (IsolationReport, error) {
	return ApplySelfSandbox(cfg)
}

// ApplySelfSandbox is the standalone form of App.SelfSandbox.
func ApplySelfSandbox(cfg SelfSandboxConfig) (IsolationReport, error) {
	if cfg.Mode == SandboxAudit {
		entries := []IsolationEntry{}
		for _, e := range platformProbeEntries() {
			// Only what self-sandbox itself would apply (namespaces
			// and cgroups are worker mechanisms, not self-sandbox).
			if e.Mechanism != "landlock" && e.Mechanism != "seccomp" &&
				e.Mechanism != "no-new-privs" {
				continue
			}
			if e.Status == "available" {
				e.Status = "audit-only"
				e.Detail += "; would be applied in enforce mode"
			}
			entries = append(entries, e)
		}
		entries = append(entries, IsolationEntry{"rlimits", "audit-only",
			fmt.Sprintf("nofile=%d fsize=%d cpu=%ds nproc=%d (0 = unchanged)",
				cfg.MaxOpenFiles, cfg.MaxFileSizeBytes, cfg.CPUSeconds, cfg.MaxProcesses)})
		entries = append(entries, IsolationEntry{"landlock-paths", "audit-only",
			fmt.Sprintf("read-only %v (+binary), data-dir %q writable, read-write %v; all other paths would be denied",
				cfg.ReadOnlyPaths, cfg.DataDir, cfg.ReadWritePaths)})
		rep := IsolationReport{Subject: "self-sandbox", Tier: "audit", Entries: entries}
		if cfg.Sink != nil {
			_ = cfg.Sink.AppendSecurityEvent(SecurityEvent{Time: time.Now(),
				Kind: "sandbox.audit", Actor: "vayu", Detail: map[string]string{"report": rep.String()}})
		}
		return rep, nil
	}
	entries, err := platformSelfSandbox(cfg)
	rep := IsolationReport{Subject: "self-sandbox", Tier: "enforce", Entries: entries}
	if cfg.Sink != nil {
		_ = cfg.Sink.AppendSecurityEvent(SecurityEvent{Time: time.Now(),
			Kind: "sandbox.enforce", Actor: "vayu", Detail: map[string]string{"report": rep.String()}})
	}
	if err != nil && !cfg.AllowDegraded {
		return rep, fmt.Errorf("vayu: self-sandbox enforce failed (fail closed): %w\n%s", err, rep.String())
	}
	return rep, nil
}

// ListenSandboxed is Listen + self-sandbox after the listener binds:
// bind first (privileged ports, cert/key reads happen before the
// sandbox), then audit/enforce, then serve. In enforce mode a sandbox
// failure shuts the server down and returns the error (fail closed)
// unless AllowDegraded. Plain Listen is untouched.
func (a *App) ListenSandboxed(addr string, cfg SelfSandboxConfig) error {
	if err := a.checkProtocols(); err != nil {
		return err
	}
	if err := a.Start(addr); err != nil {
		return err
	}
	rep, err := a.SelfSandbox(cfg)
	if err != nil {
		_ = a.Shutdown(context.Background())
		return err
	}
	a.Logger().Info("self-sandbox", Map{"report": rep.String()})
	a.fireStartup()
	a.printBanner(a.Addr())
	a.waitShutdown()
	return nil
}

// ---- Admin listener: mTLS + capability, separate from data plane ----

// AdminCapCheck decides whether an admin request may proceed. peer is
// the verified mTLS client certificate (nil only if client certs were
// explicitly waived); capToken is the X-Kavach-Cap header value.
// Returning false denies with 403. A nil AdminCapCheck denies all.
type AdminCapCheck func(ctx context.Context, peer *x509.Certificate, capToken string) bool

// AdminConfig configures the admin listener (config-struct form).
type AdminConfig struct {
	Addr      string
	TLSConfig *tls.Config // must require+verify client certs (see below)
	CapCheck  AdminCapCheck
	Handler   http.Handler
	// AllowNoClientCert explicitly waives mTLS (cap check still runs).
	// Default false: a TLS config without RequireAndVerifyClientCert
	// + ClientCAs is a startup error, not a silent downgrade.
	AllowNoClientCert bool
	Sink              SecurityEventSink
}

// ListenAdmin serves the admin handler on a separate mTLS+cap
// listener (blocking). It never shares the data-plane listener.
func (a *App) ListenAdmin(addr string, tlsConfig *tls.Config, capCheck AdminCapCheck, handler http.Handler) error {
	ln, srv, err := a.startAdmin(AdminConfig{Addr: addr, TLSConfig: tlsConfig,
		CapCheck: capCheck, Handler: handler}, false)
	if err != nil {
		return err
	}
	return srv.Serve(ln)
}

// StartAdmin is the non-blocking config-struct form; it returns the
// listener (for tests/embedding) and the server.
func (a *App) StartAdmin(cfg AdminConfig) (net.Listener, *http.Server, error) {
	return a.startAdmin(cfg, true)
}

func (a *App) startAdmin(cfg AdminConfig, serveInBackground bool) (net.Listener, *http.Server, error) {
	if cfg.Handler == nil {
		return nil, nil, fmt.Errorf("vayu: admin handler is nil")
	}
	if cfg.TLSConfig == nil {
		return nil, nil, fmt.Errorf("vayu: admin listener requires a TLS config (mTLS); plaintext admin is refused")
	}
	tc := cfg.TLSConfig.Clone()
	if tc.MinVersion < tls.VersionTLS13 {
		tc.MinVersion = tls.VersionTLS13 // admin is TLS 1.3 only
	}
	if !cfg.AllowNoClientCert {
		if tc.ClientAuth != tls.RequireAndVerifyClientCert || tc.ClientCAs == nil {
			return nil, nil, fmt.Errorf("vayu: admin TLS must set ClientAuth=RequireAndVerifyClientCert and ClientCAs " +
				"(or explicitly AllowNoClientCert); refusing silent downgrade")
		}
	}
	raw, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, nil, err
	}
	ln := tls.NewListener(raw, tc)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var peer *x509.Certificate
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peer = r.TLS.PeerCertificates[0]
		}
		token := r.Header.Get("X-Kavach-Cap")
		allowed := cfg.CapCheck != nil && cfg.CapCheck(r.Context(), peer, token)
		if cfg.Sink != nil {
			kind := "admin.action"
			if !allowed {
				kind = "admin.deny"
			}
			subject := ""
			if peer != nil {
				subject = peer.Subject.String()
			}
			_ = cfg.Sink.AppendSecurityEvent(SecurityEvent{Time: time.Now(),
				Kind: kind, Actor: "admin", Subject: subject,
				Detail: map[string]string{"method": r.Method, "path": r.URL.Path}})
		}
		if !allowed {
			http.Error(w, "admin capability required", http.StatusForbidden)
			return
		}
		cfg.Handler.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if serveInBackground {
		go func() { _ = srv.Serve(ln) }()
	}
	return ln, srv, nil
}

// ---- Signed config reload ----

// SignedConfigBundle is one signed config payload. The signature
// covers a domain-separated canonical form (see configSigningInput),
// so a bundle cannot be replayed as another message type, key, or
// version.
type SignedConfigBundle struct {
	KeyID     string    `json:"key_id"`
	Version   uint64    `json:"version"`
	IssuedAt  time.Time `json:"issued_at"`
	Payload   []byte    `json:"payload"`
	Signature []byte    `json:"signature"`
}

func configSigningInput(b SignedConfigBundle) []byte {
	head := fmt.Sprintf("vayu-kavach-config-v1\n%s\n%d\n%d\n",
		b.KeyID, b.Version, b.IssuedAt.Unix())
	return append([]byte(head), b.Payload...)
}

// SignConfigBundle signs a config payload with an Ed25519 key.
func SignConfigBundle(priv ed25519.PrivateKey, keyID string, version uint64, payload []byte) SignedConfigBundle {
	b := SignedConfigBundle{KeyID: keyID, Version: version,
		IssuedAt: time.Now().UTC().Truncate(time.Second), Payload: payload}
	b.Signature = ed25519.Sign(priv, configSigningInput(b))
	return b
}

// VerifySignedConfig checks a bundle's signature (no apply, no state).
func VerifySignedConfig(pub ed25519.PublicKey, b SignedConfigBundle) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("vayu: bad Ed25519 public key")
	}
	if len(b.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("vayu: signed config: bad signature length")
	}
	if !ed25519.Verify(pub, configSigningInput(b), b.Signature) {
		return fmt.Errorf("vayu: signed config: signature verification failed (key %q version %d)",
			b.KeyID, b.Version)
	}
	return nil
}

// SignedConfigReloader applies only verified, non-rolled-back config
// bundles. Verify-before-apply is structural: Apply is unreachable
// for an unverified bundle.
type SignedConfigReloader struct {
	Pub    ed25519.PublicKey
	KeyID  string // expected key id (empty = any, still signature-checked)
	Apply  func(payload []byte) error
	Sink   SecurityEventSink
	MaxAge time.Duration // 0 = no age limit

	mu          sync.Mutex
	lastVersion uint64
	applied     bool
}

// Reload verifies then applies one bundle. Rejections and applies are
// ledger events; a failed Apply does not advance the version, so the
// same bundle may be retried.
func (r *SignedConfigReloader) Reload(b SignedConfigBundle) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	reject := func(err error) error {
		if r.Sink != nil {
			_ = r.Sink.AppendSecurityEvent(SecurityEvent{Time: time.Now(),
				Kind: "config.reject", Actor: "signed-config",
				Detail: map[string]string{"key_id": b.KeyID,
					"version": fmt.Sprint(b.Version), "error": err.Error()}})
		}
		return err
	}
	if r.KeyID != "" && b.KeyID != r.KeyID {
		return reject(fmt.Errorf("vayu: signed config: key id %q, want %q", b.KeyID, r.KeyID))
	}
	if err := VerifySignedConfig(r.Pub, b); err != nil {
		return reject(err)
	}
	if r.applied && b.Version <= r.lastVersion {
		return reject(fmt.Errorf("vayu: signed config: version %d <= applied %d (rollback refused)",
			b.Version, r.lastVersion))
	}
	if r.MaxAge > 0 && time.Since(b.IssuedAt) > r.MaxAge {
		return reject(fmt.Errorf("vayu: signed config: bundle too old (%s)", time.Since(b.IssuedAt)))
	}
	if r.Apply != nil {
		if err := r.Apply(b.Payload); err != nil {
			return reject(fmt.Errorf("vayu: signed config apply: %w", err))
		}
	}
	r.lastVersion = b.Version
	r.applied = true
	if r.Sink != nil {
		_ = r.Sink.AppendSecurityEvent(SecurityEvent{Time: time.Now(),
			Kind: "config.change", Actor: "signed-config",
			Detail: map[string]string{"key_id": b.KeyID, "version": fmt.Sprint(b.Version)}})
	}
	return nil
}

// LastVersion returns the last applied bundle version (0 = none).
func (r *SignedConfigReloader) LastVersion() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastVersion
}

// ReloadSignedConfig is the one-shot app form: verify + apply + event.
func (a *App) ReloadSignedConfig(b SignedConfigBundle, pub ed25519.PublicKey,
	apply func([]byte) error, sink SecurityEventSink) error {
	r := &SignedConfigReloader{Pub: pub, Apply: apply, Sink: sink}
	return r.Reload(b)
}

// WatchSignedConfigFile polls a JSON bundle file and reloads on
// change. Unsigned/tampered content is rejected by the reloader and
// reported via onError; the running config is never touched by an
// unverified bundle.
func WatchSignedConfigFile(ctx context.Context, path string, interval time.Duration,
	r *SignedConfigReloader, onError func(error)) error {
	if interval <= 0 {
		interval = time.Second
	}
	var last string
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			data, err := os.ReadFile(path)
			if err != nil || string(data) == last {
				continue
			}
			last = string(data)
			var b SignedConfigBundle
			if err := json.Unmarshal(data, &b); err != nil {
				if onError != nil {
					onError(fmt.Errorf("vayu: signed config file: %w", err))
				}
				continue
			}
			if err := r.Reload(b); err != nil && onError != nil {
				onError(err)
			}
		}
	}
}
