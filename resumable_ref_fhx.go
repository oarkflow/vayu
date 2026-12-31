package vayu

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- Resumable uploads (tus-style offset protocol) ----

// ResumableUploadConfig bounds resumable uploads. Zero values get
// the defaults in MountResumableUploads; negative values disable
// the corresponding cap (explicit opt-out, not recommended).
type ResumableUploadConfig struct {
	// Auth, when set, wraps every upload route (create/head/patch).
	// Without it the routes rely on global middleware (e.g. Hardened
	// default-deny auth); mounting them on a public app with neither
	// is an unauthenticated file-write surface, so set Auth.
	Auth Middleware
	// MaxUploadBytes caps one upload's total size (default 100 MiB).
	MaxUploadBytes int64
	// QuotaBytes caps the total bytes of all in-progress uploads in
	// the directory (default 1 GiB).
	QuotaBytes int64
	// TTL expires in-progress uploads: files older than TTL are
	// swept on create and refused on head/patch (default 24h).
	TTL time.Duration
}

// ResumableUploadOption configures MountResumableUploads.
type ResumableUploadOption func(*ResumableUploadConfig)

func ResumableAuth(mw Middleware) ResumableUploadOption {
	return func(c *ResumableUploadConfig) { c.Auth = mw }
}
func ResumableMaxUploadBytes(v int64) ResumableUploadOption {
	return func(c *ResumableUploadConfig) { c.MaxUploadBytes = v }
}
func ResumableQuotaBytes(v int64) ResumableUploadOption {
	return func(c *ResumableUploadConfig) { c.QuotaBytes = v }
}
func ResumableTTL(v time.Duration) ResumableUploadOption {
	return func(c *ResumableUploadConfig) { c.TTL = v }
}

type ResumableUploads struct {
	Dir string
	cfg ResumableUploadConfig
	mu  sync.Mutex
}

// validUploadID accepts only IDs this server issues (RandomToken:
// 48 lowercase hex chars). Anything else — traversal, separators,
// dotfiles — is refused before it touches the filesystem.
func validUploadID(id string) bool {
	if len(id) != 48 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func (up *ResumableUploads) path(id string) (string, bool) {
	if !validUploadID(id) {
		return "", false
	}
	return filepath.Join(up.Dir, id+".part"), true
}

// sweepLocked removes expired uploads and returns total bytes used.
// Caller holds up.mu.
func (up *ResumableUploads) sweepLocked(now time.Time) int64 {
	entries, err := os.ReadDir(up.Dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if up.cfg.TTL > 0 && now.Sub(info.ModTime()) > up.cfg.TTL {
			_ = os.Remove(filepath.Join(up.Dir, e.Name()))
			continue
		}
		total += info.Size()
	}
	return total
}

func (up *ResumableUploads) expired(info os.FileInfo, now time.Time) bool {
	return up.cfg.TTL > 0 && now.Sub(info.ModTime()) > up.cfg.TTL
}

// MountResumableUploads mounts tus-style resumable uploads at path,
// storing in-progress files in dir. See ResumableUploadConfig for
// the auth hook and the caps that apply by default.
func (a *App) MountResumableUploads(path, dir string, opts ...ResumableUploadOption) *App {
	cfg := ResumableUploadConfig{
		MaxUploadBytes: 100 << 20,
		QuotaBytes:     1 << 30,
		TTL:            24 * time.Hour,
	}
	for _, o := range opts {
		o(&cfg)
	}
	_ = os.MkdirAll(dir, 0o755)
	up := &ResumableUploads{Dir: dir, cfg: cfg}
	wrap := func(h Handler) Handler {
		if cfg.Auth != nil {
			return cfg.Auth(h)
		}
		return h
	}
	a.Post(path, wrap(func(c Ctx) error {
		up.mu.Lock()
		defer up.mu.Unlock()
		if cfg.QuotaBytes > 0 && up.sweepLocked(time.Now()) >= cfg.QuotaBytes {
			return Err(507, "upload quota exceeded")
		}
		id := RandomToken()
		if err := os.WriteFile(filepath.Join(dir, id+".part"), nil, 0o600); err != nil {
			return err
		}
		c.Set("Location", path+"/"+id)
		c.Set("Upload-Offset", "0")
		c.Status(201)
		return c.SendString(id)
	}))
	a.Head(path+"/:id", wrap(func(c Ctx) error {
		p, ok := up.path(c.Params("id"))
		if !ok {
			return Err(404, "upload not found")
		}
		fi, err := os.Stat(p)
		if err != nil {
			return Err(404, "upload not found")
		}
		if up.expired(fi, time.Now()) {
			_ = os.Remove(p)
			return Err(410, "upload expired")
		}
		c.Set("Upload-Offset", strconv.FormatInt(fi.Size(), 10))
		return nil
	}))
	a.Patch(path+"/:id", wrap(func(c Ctx) error {
		up.mu.Lock()
		defer up.mu.Unlock()
		p, ok := up.path(c.Params("id"))
		if !ok {
			return Err(404, "upload not found")
		}
		fi, err := os.Stat(p)
		if err != nil {
			return Err(404, "upload not found")
		}
		if up.expired(fi, time.Now()) {
			_ = os.Remove(p)
			return Err(410, "upload expired")
		}
		offset, _ := strconv.ParseInt(c.Get("Upload-Offset"), 10, 64)
		if offset != fi.Size() {
			return Err(409, "offset mismatch")
		}
		body := c.Body()
		newSize := fi.Size() + int64(len(body))
		if cfg.MaxUploadBytes > 0 && newSize > cfg.MaxUploadBytes {
			return Err(413, "upload exceeds maximum size")
		}
		if cfg.QuotaBytes > 0 && up.sweepLocked(time.Now())+int64(len(body)) > cfg.QuotaBytes {
			return Err(507, "upload quota exceeded")
		}
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, werr := f.Write(body)
		_ = f.Close()
		if werr != nil {
			return werr
		}
		c.Set("Upload-Offset", strconv.FormatInt(newSize, 10))
		c.Status(204)
		return nil
	}))
	return a
}

// ---- Runtime Execution Fabric: typed-fact DAG ----
type FactKey[T any] struct{ Name string }
type Facts struct {
	mu sync.Mutex
	m  map[string]any
}

func NewFacts() *Facts { return &Facts{m: map[string]any{}} }
func SetFact[T any](f *Facts, k FactKey[T], v T) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[k.Name] = v
}
func GetFact[T any](f *Facts, k FactKey[T]) (T, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[k.Name].(T)
	return v, ok
}

type REFNode struct {
	Name string
	Deps []string
	Run  func(f *Facts) error
}
type REF struct{ nodes []REFNode }

func NewREF() *REF { return &REF{} }
func (r *REF) Add(n REFNode) *REF {
	r.nodes = append(r.nodes, n)
	return r
}
func (r *REF) Execute(f *Facts) error {
	done := map[string]bool{}
	for len(done) < len(r.nodes) {
		progress := false
		for _, n := range r.nodes {
			if done[n.Name] {
				continue
			}
			ready := true
			for _, d := range n.Deps {
				if !done[d] {
					ready = false
				}
			}
			if !ready {
				continue
			}
			if err := n.Run(f); err != nil {
				return err
			}
			done[n.Name] = true
			progress = true
		}
		if !progress {
			return Err(500, "ref: dependency cycle")
		}
	}
	return nil
}

// ---- FHX replayable exchange frames ----
type FHXFrame struct {
	ID      string
	Method  string
	Path    string
	Headers map[string]string
	Body    []byte
	Status  int
}

func (f FHXFrame) Encode() []byte {
	var b strings.Builder
	b.WriteString("FHX/1 " + f.Method + " " + f.Path + "\n")
	for k, v := range f.Headers {
		b.WriteString(k + ": " + v + "\n")
	}
	b.WriteString("\n")
	return append([]byte(b.String()), f.Body...)
}
