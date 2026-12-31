package vayu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu/stores"
)

// Store types live in the stores subpackage; aliases keep the
// vayu.Store surface stable.
type Store = stores.Store
type MemoryStore = stores.MemoryStore
type FileStore = stores.FileStore
type NullStore = stores.NullStore

func NewMemoryStore() *MemoryStore                { return stores.NewMemoryStore() }
func NewFileStore(dir string) (*FileStore, error) { return stores.NewFileStore(dir) }

// App store wiring (memory default).
func (a *App) SetStore(s Store) *App { a.store = s; return a }
func (a *App) Store() Store {
	if a.store == nil {
		a.store = NewMemoryStore()
	}
	return a.store
}

func StoreSetJSON(s Store, key string, v any, ttl time.Duration) error {
	return stores.SetJSON(s, key, v, ttl)
}
func StoreGetJSON(s Store, key string, v any) bool { return stores.GetJSON(s, key, v) }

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
	CookieName string        // default vayu_session
	TTL        time.Duration // absolute, default 7d
	IdleTTL    time.Duration // inactivity timeout (0 = TTL)
	Rolling    bool          // refresh expiry on each request
	Secure     bool
	SameSite   string // default Lax
	Domain     string
	Path       string
	Store      Store  // default app Store (memory)
	Secret     string // if set, session id cookie is signed
	// RequireSigned refuses to run unsigned (implied under Hardened,
	// where Secret falls back to Config.AuthSecret; with neither set
	// the middleware fails closed instead of issuing unsigned cookies).
	RequireSigned bool
	// InsecureAllowHTTP disables the Secure/__Host- defaults that apply
	// under TLS/Hardened. Explicit opt-out for local http development.
	InsecureAllowHTTP bool
	Skip              func(c Ctx) bool
	ErrorHandler      func(c Ctx, err error) error
	Enabled           *bool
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
	created time.Time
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

func (s *Session) save() error {
	if s.store == nil {
		return Err(500, "session store not configured")
	}
	if s.destroy {
		return s.store.Delete("sess:" + s.ID)
	}
	if !s.dirty && !s.cfg.Rolling {
		return nil
	}
	ttl := s.cfg.TTL
	if s.cfg.IdleTTL > 0 {
		ttl = s.cfg.IdleTTL
	}
	created := s.created
	if created.IsZero() {
		created = time.Now()
		s.created = created
	}
	// Absolute TTL: never extend beyond created+TTL.
	if remain := time.Until(created.Add(s.cfg.TTL)); remain < ttl {
		ttl = remain
	}
	if ttl <= 0 {
		return s.store.Delete("sess:" + s.ID)
	}
	payload := sessionPayload{Data: s.data, Flash: s.flash, Created: created, Seen: time.Now()}
	return StoreSetJSON(s.store, "sess:"+s.ID, payload, ttl)
}

// Bounded session locks: an entry exists only while a request holds or
// waits for it (refcounted), so attacker-chosen session IDs cannot
// grow this map without bound.
type sessionLockEntry struct {
	mu   sync.Mutex
	refs int
}

var sessionLocks = struct {
	mu sync.Mutex
	m  map[string]*sessionLockEntry
}{m: map[string]*sessionLockEntry{}}

const maxSessionLocks = 100000

func lockSession(id string) func() {
	sessionLocks.mu.Lock()
	e, ok := sessionLocks.m[id]
	if !ok {
		if len(sessionLocks.m) >= maxSessionLocks {
			// Refuse new lock entries rather than grow unbounded;
			// caller still proceeds under a private lock (session
			// store remains the source of truth).
			sessionLocks.mu.Unlock()
			var private sync.Mutex
			private.Lock()
			return private.Unlock
		}
		e = &sessionLockEntry{}
		sessionLocks.m[id] = e
	}
	e.refs++
	sessionLocks.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		sessionLocks.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(sessionLocks.m, id)
		}
		sessionLocks.mu.Unlock()
	}
}

func sessionLockCount() int {
	sessionLocks.mu.Lock()
	defer sessionLocks.mu.Unlock()
	return len(sessionLocks.m)
}

// secureSessionCookie decides Secure + __Host- naming for a request.
func secureSessionCookie(cfg SessionConfig, hardened bool, c *ctx) (name string, secure bool) {
	secure = cfg.Secure || hardened || c.TLSState() != nil ||
		c.Protocol() == "https" || c.Protocol() == "http3"
	if cfg.InsecureAllowHTTP {
		secure = cfg.Secure
	}
	name = cfg.CookieName
	// __Host- requires Secure, Path=/, no Domain.
	if secure && cfg.Domain == "" && (cfg.Path == "" || cfg.Path == "/") &&
		!strings.HasPrefix(name, "__Host-") && !strings.HasPrefix(name, "__Secure-") {
		name = "__Host-" + name
	}
	return name, secure
}

// Sessions middleware: loads/creates session, saves after handler,
// sets cookie (signed if Secret; signing is mandatory under Hardened),
// rolling/idle expiry. Under TLS/Hardened the cookie is Secure and
// __Host--prefixed. Save failures are returned, never swallowed.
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
	hardened := a != nil && a.cfg.Hardened
	if hardened {
		cfg.RequireSigned = true
		if cfg.Secret == "" {
			cfg.Secret = a.cfg.AuthSecret
		}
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
			if cfg.RequireSigned && cfg.Secret == "" {
				// Unsigned sessions are impossible under Hardened.
				return Err(500, "sessions require a signing secret (Config.AuthSecret or SessionConfig.Secret)")
			}
			cc := c.(*ctx)
			cookieName, secure := secureSessionCookie(cfg, hardened, cc)
			id := ""
			if cfg.Secret != "" {
				if v, ok := cc.SignedCookie(cookieName, cfg.Secret); ok {
					id = v
				} else if cookieName != cfg.CookieName {
					// Migrate a pre-__Host- signed cookie once.
					if v, ok := cc.SignedCookie(cfg.CookieName, cfg.Secret); ok {
						id = v
					}
				}
			} else {
				id = cc.Cookie(cookieName)
			}
			sess := &Session{store: store, cfg: cfg, data: map[string]any{}}
			if id == "" {
				id = randomToken()
				sess.isNew = true
				sess.dirty = true
				sess.created = time.Now()
			}
			sess.ID = id
			unlock := lockSession(id)
			if !sess.isNew {
				var payload sessionPayload
				if StoreGetJSON(store, "sess:"+id, &payload) {
					if !payload.Created.IsZero() && time.Since(payload.Created) > cfg.TTL {
						_ = store.Delete("sess:" + id)
						sess.ID = randomToken()
						sess.created = time.Now()
						sess.isNew = true
						sess.dirty = true
					} else {
						sess.created = payload.Created
						sess.data = payload.Data
						sess.flash = payload.Flash
						if sess.data == nil {
							sess.data = map[string]any{}
						}
					}
				} else {
					// Unknown/expired ID: never adopt a client-chosen
					// session ID (fixation); mint a fresh one.
					sess.ID = randomToken()
					sess.created = time.Now()
					sess.isNew = true
					sess.dirty = true
				}
			}
			cc.session = sess
			err := next(c)
			saveErr := sess.save()
			unlock()
			copts := CookieOptions{
				HTTPOnly: true, Secure: secure, SameSite: cfg.SameSite,
				Domain: cfg.Domain, Path: cfg.Path,
				MaxAge: int(cfg.TTL.Seconds()),
			}
			if sess.destroy {
				cc.SetCookieOpts(cookieName, "", CookieOptions{MaxAge: -1, HTTPOnly: true, Secure: secure, Path: cfg.Path})
			} else if cfg.Secret != "" {
				cc.SetSignedCookie(cookieName, sess.ID, cfg.Secret, copts)
			} else {
				cc.SetCookieOpts(cookieName, sess.ID, copts)
			}
			if err != nil {
				return err
			}
			if saveErr != nil {
				return Err(500, "session save failed")
			}
			return nil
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
