package vayu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sujit/vayu/json"
)

// ---- Generic Store interface ----
//
// Store is THE storage abstraction: sessions, cache, rate limits,
// feature flags, etc. all sit on it. Built-in: MemoryStore (default),
// FileStore, NullStore. Plugins: Redis/SQL/S3 implementations.

type Store interface {
	Get(key string) ([]byte, bool)
	Set(key string, value []byte, ttl time.Duration) error
	Delete(key string) error
	Has(key string) bool
	Keys(prefix string) []string
	Clear() error
}

// MemoryStore: default, TTL + janitor + max-entries eviction.
type MemoryStore struct {
	mu         sync.RWMutex
	items      map[string]storeItem
	MaxEntries int
}
type storeItem struct {
	value   []byte
	expires time.Time
}

func NewMemoryStore() *MemoryStore {
	s := &MemoryStore{items: map[string]storeItem{}}
	go s.janitor()
	return s
}
func (s *MemoryStore) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		s.mu.Lock()
		for k, it := range s.items {
			if !it.expires.IsZero() && now.After(it.expires) {
				delete(s.items, k)
			}
		}
		s.mu.Unlock()
	}
}
func (s *MemoryStore) Get(key string) ([]byte, bool) {
	s.mu.RLock()
	it, ok := s.items[key]
	s.mu.RUnlock()
	if !ok || (!it.expires.IsZero() && time.Now().After(it.expires)) {
		return nil, false
	}
	return append([]byte{}, it.value...), true
}
func (s *MemoryStore) Set(key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.MaxEntries > 0 && len(s.items) >= s.MaxEntries {
		// evict arbitrary oldest-ish (first key)
		for k := range s.items {
			delete(s.items, k)
			break
		}
	}
	it := storeItem{value: append([]byte{}, value...)}
	if ttl > 0 {
		it.expires = time.Now().Add(ttl)
	}
	s.items[key] = it
	return nil
}
func (s *MemoryStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
	return nil
}
func (s *MemoryStore) Has(key string) bool { _, ok := s.Get(key); return ok }
func (s *MemoryStore) Keys(prefix string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for k := range s.items {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
func (s *MemoryStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = map[string]storeItem{}
	return nil
}

// FileStore: one JSON file per key under dir, atomic writes, TTL in file.
type FileStore struct {
	Dir string
	mu  sync.Mutex
}

func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &FileStore{Dir: dir}, nil
}

type fileEntry struct {
	Value   []byte    `json:"v"`
	Expires time.Time `json:"exp,omitempty"`
}

func (s *FileStore) path(key string) string {
	h := sha256.Sum256([]byte(key))
	return filepath.Join(s.Dir, base64.RawURLEncoding.EncodeToString(h[:])+".json")
}
func (s *FileStore) Get(key string) ([]byte, bool) {
	b, err := os.ReadFile(s.path(key))
	if err != nil {
		return nil, false
	}
	var e fileEntry
	if json.Unmarshal(b, &e) != nil {
		return nil, false
	}
	if !e.Expires.IsZero() && time.Now().After(e.Expires) {
		os.Remove(s.path(key))
		return nil, false
	}
	return e.Value, true
}
func (s *FileStore) Set(key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := fileEntry{Value: value}
	if ttl > 0 {
		e.Expires = time.Now().Add(ttl)
	}
	b, _ := json.Marshal(e)
	tmp := s.path(key) + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(key))
}
func (s *FileStore) Delete(key string) error { return os.Remove(s.path(key)) }
func (s *FileStore) Has(key string) bool     { _, ok := s.Get(key); return ok }
func (s *FileStore) Keys(prefix string) []string {
	// hashed filenames: prefix filtering not possible; return all files
	entries, _ := os.ReadDir(s.Dir)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
func (s *FileStore) Clear() error {
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		os.Remove(filepath.Join(s.Dir, e.Name()))
	}
	return nil
}

// NullStore discards everything (testing/disabled).
type NullStore struct{}

func (NullStore) Get(string) ([]byte, bool)               { return nil, false }
func (NullStore) Set(string, []byte, time.Duration) error { return nil }
func (NullStore) Delete(string) error                     { return nil }
func (NullStore) Has(string) bool                         { return false }
func (NullStore) Keys(string) []string                    { return nil }
func (NullStore) Clear() error                            { return nil }

// App store wiring (memory default).
func (a *App) SetStore(s Store) *App { a.store = s; return a }
func (a *App) Store() Store {
	if a.store == nil {
		a.store = NewMemoryStore()
	}
	return a.store
}

// StoreJSON helpers.
func StoreSetJSON(s Store, key string, v any, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Set(key, b, ttl)
}
func StoreGetJSON(s Store, key string, v any) bool {
	b, ok := s.Get(key)
	if !ok {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

// ---- Cookies (complete) ----

// Cookies returns all request cookies.
func (c *ctx) Cookies() map[string]string {
	out := map[string]string{}
	raw := c.Get("Cookie")
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if k, v, ok := strings.Cut(part, "="); ok {
			out[k] = v
		}
	}
	return out
}

// ClearCookie expires a cookie.
func (c *ctx) ClearCookie(name string) {
	c.SetCookieOpts(name, "", CookieOptions{MaxAge: -1, HTTPOnly: true})
}

// Encrypted cookies (AES-256-GCM, key = SHA256(secret)).
func encryptValue(secret, plaintext string) string {
	key := sha256.Sum256([]byte(secret))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(ct)
}
func decryptValue(secret, encoded string) (string, bool) {
	ct, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	key := sha256.Sum256([]byte(secret))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	if len(ct) < gcm.NonceSize() {
		return "", false
	}
	pt, err := gcm.Open(nil, ct[:gcm.NonceSize()], ct[gcm.NonceSize():], nil)
	if err != nil {
		return "", false
	}
	return string(pt), true
}

func (c *ctx) SetEncryptedCookie(name, value, secret string, o CookieOptions) {
	c.SetCookieOpts(name, encryptValue(secret, value), o)
}
func (c *ctx) EncryptedCookie(name, secret string) (string, bool) {
	raw := c.Cookie(name)
	if raw == "" {
		return "", false
	}
	return decryptValue(secret, raw)
}

// ---- Sessions (complete) ----

type SessionConfig struct {
	CookieName   string        // default vayu_session
	TTL          time.Duration // absolute, default 7d
	IdleTTL      time.Duration // inactivity timeout (0 = TTL)
	Rolling      bool          // refresh expiry on each request
	Secure       bool
	SameSite     string // default Lax
	Domain       string
	Path         string
	Store        Store  // default app Store (memory)
	Secret       string // if set, session id cookie is signed
	Skip         func(c Ctx) bool
	ErrorHandler func(c Ctx, err error) error
	Enabled      *bool
}

func (cfg SessionConfig) skipped(c Ctx) bool {
	if cfg.Enabled != nil && !*cfg.Enabled {
		return true
	}
	return cfg.Skip != nil && cfg.Skip(c)
}

// Session is a rich session object.
type Session struct {
	ID      string
	data    map[string]any
	flash   map[string]any
	store   Store
	cfg     SessionConfig
	dirty   bool
	destroy bool
	isNew   bool
}

func (s *Session) Get(key string) any    { return s.data[key] }
func (s *Session) Set(key string, v any) { s.data[key] = v; s.dirty = true }
func (s *Session) Delete(key string)     { delete(s.data, key); s.dirty = true }
func (s *Session) Has(key string) bool   { _, ok := s.data[key]; return ok }
func (s *Session) All() map[string]any   { return s.data }
func (s *Session) IsNew() bool           { return s.isNew }
func (s *Session) Flash(key string, v any) {
	if s.flash == nil {
		s.flash = map[string]any{}
	}
	s.flash[key] = v
	s.dirty = true
}

// Flashes returns and clears flash messages.
func (s *Session) Flashes() map[string]any {
	f := s.flash
	s.flash = nil
	s.dirty = true
	if f == nil {
		return map[string]any{}
	}
	return f
}

// Regenerate rotates session ID (fixation protection), keeps data.
func (s *Session) Regenerate() {
	s.store.Delete("sess:" + s.ID)
	s.ID = randomToken()
	s.dirty = true
}

// Destroy deletes session.
func (s *Session) Destroy() {
	s.destroy = true
	s.data = map[string]any{}
}

type sessionPayload struct {
	Data    map[string]any `json:"data"`
	Flash   map[string]any `json:"flash,omitempty"`
	Created time.Time      `json:"created"`
	Seen    time.Time      `json:"seen"`
}

func (s *Session) save() {
	if s.destroy {
		s.store.Delete("sess:" + s.ID)
		return
	}
	if !s.dirty && !s.cfg.Rolling {
		return
	}
	ttl := s.cfg.TTL
	if s.cfg.IdleTTL > 0 {
		ttl = s.cfg.IdleTTL
	}
	payload := sessionPayload{Data: s.data, Flash: s.flash, Seen: time.Now()}
	StoreSetJSON(s.store, "sess:"+s.ID, payload, ttl)
}

// Sessions middleware: loads/creates session, saves after handler,
// sets cookie (signed if Secret), rolling/idle expiry.
func (a *App) Sessions(cfg SessionConfig, opts ...SessionOption) Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "vayu_session"
	}
	if cfg.TTL == 0 {
		cfg.TTL = 7 * 24 * time.Hour
	}
	if cfg.SameSite == "" {
		cfg.SameSite = "Lax"
	}
	store := cfg.Store
	if store == nil {
		store = a.Store()
	}
	cfg.Store = store
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			cc := c.(*ctx)
			id := ""
			if cfg.Secret != "" {
				if v, ok := cc.SignedCookie(cfg.CookieName, cfg.Secret); ok {
					id = v
				}
			} else {
				id = cc.Cookie(cfg.CookieName)
			}
			sess := &Session{store: store, cfg: cfg, data: map[string]any{}}
			if id != "" {
				var payload sessionPayload
				if StoreGetJSON(store, "sess:"+id, &payload) {
					sess.ID = id
					sess.data = payload.Data
					sess.flash = payload.Flash
					if sess.data == nil {
						sess.data = map[string]any{}
					}
				}
			}
			if sess.ID == "" {
				sess.ID = randomToken()
				sess.isNew = true
				sess.dirty = true
			}
			cc.session = sess
			err := next(c)
			sess.save()
			opts := CookieOptions{
				HTTPOnly: true, Secure: cfg.Secure, SameSite: cfg.SameSite,
				Domain: cfg.Domain, Path: cfg.Path,
				MaxAge: int(cfg.TTL.Seconds()),
			}
			if sess.destroy {
				cc.ClearCookie(cfg.CookieName)
			} else if cfg.Secret != "" {
				cc.SetSignedCookie(cfg.CookieName, sess.ID, cfg.Secret, opts)
			} else {
				cc.SetCookieOpts(cfg.CookieName, sess.ID, opts)
			}
			return err
		}
	}
}

// Sess returns the session (requires Sessions middleware; creates
// ad-hoc memory session otherwise).
func (c *ctx) Sess() *Session {
	if c.session != nil {
		return c.session
	}
	c.session = &Session{
		ID: randomToken(), data: map[string]any{},
		store: c.app.Store(), cfg: SessionConfig{TTL: 7 * 24 * time.Hour},
		isNew: true, dirty: true,
	}
	return c.session
}

// FileSessionStore / MemorySessionStore convenience constructors.
func FileSessionStore(dir string) (Store, error) { return NewFileStore(dir) }
func MemorySessionStore() Store                  { return NewMemoryStore() }
