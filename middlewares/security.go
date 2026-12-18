package middlewares

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// ---- Security framework (zero-dependency) ----

// SecurityHeaders: full modern header set with CSP builder.
// Config struct + functional options; every header value configurable,
// "-" omits a header. Skip/Enabled/ErrorHandler via embedded BaseConfig.
type SecurityHeadersConfig struct {
	BaseConfig
	CSP                 string
	HSTSMaxAge          int
	HSTSValue           string // full HSTS value; overrides HSTSMaxAge; "-" omits
	FrameOptions        string
	ReferrerPolicy      string
	PermissionsPol      string
	CrossOriginOpener   string
	CrossOriginEmbedder string
	CrossOriginResource string
	ContentTypeOptions  string // default nosniff; "-" omits
	XSSProtection       string // default 0; "-" omits
}

type SecurityHeadersOption func(*SecurityHeadersConfig)

func SecurityHeadersCSP(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.CSP = v }
}
func SecurityHeadersHSTSMaxAge(v int) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.HSTSMaxAge = v }
}
func SecurityHeadersHSTSValue(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.HSTSValue = v }
}
func SecurityHeadersFrameOptions(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.FrameOptions = v }
}
func SecurityHeadersReferrerPolicy(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.ReferrerPolicy = v }
}
func SecurityHeadersPermissionsPolicy(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.PermissionsPol = v }
}
func SecurityHeadersCrossOriginOpener(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.CrossOriginOpener = v }
}
func SecurityHeadersCrossOriginEmbedder(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.CrossOriginEmbedder = v }
}
func SecurityHeadersCrossOriginResource(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.CrossOriginResource = v }
}
func SecurityHeadersContentTypeOptions(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.ContentTypeOptions = v }
}
func SecurityHeadersXSSProtection(v string) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.XSSProtection = v }
}
func SecurityHeadersSkip(fn func(c vayu.Ctx) bool) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.Skip = fn }
}
func SecurityHeadersErrorHandler(fn func(c vayu.Ctx, err error) error) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.ErrorHandler = fn }
}
func SecurityHeadersEnabled(v bool) SecurityHeadersOption {
	return func(c *SecurityHeadersConfig) { c.Enabled = &v }
}

func SecurityHeaders(cfg SecurityHeadersConfig, opts ...SecurityHeadersOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.HSTSMaxAge == 0 {
		cfg.HSTSMaxAge = 31536000
	}
	if cfg.FrameOptions == "" {
		cfg.FrameOptions = "DENY"
	}
	if cfg.ReferrerPolicy == "" {
		cfg.ReferrerPolicy = "strict-origin-when-cross-origin"
	}
	if cfg.CSP == "" {
		cfg.CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
	}
	if cfg.PermissionsPol == "" {
		cfg.PermissionsPol = "camera=(), microphone=(), geolocation=()"
	}
	if cfg.ContentTypeOptions == "" {
		cfg.ContentTypeOptions = "nosniff"
	}
	if cfg.XSSProtection == "" {
		cfg.XSSProtection = "0"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if cfg.CSP != "-" {
				c.Set("Content-Security-Policy", cfg.CSP)
			}
			if cfg.HSTSValue == "-" {
				// omit
			} else if cfg.HSTSValue != "" {
				c.Set("Strict-Transport-Security", cfg.HSTSValue)
			} else {
				c.Set("Strict-Transport-Security", fmt.Sprintf("max-age=%d; includeSubDomains; preload", cfg.HSTSMaxAge))
			}
			if cfg.FrameOptions != "-" {
				c.Set("X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ContentTypeOptions != "-" {
				c.Set("X-Content-Type-Options", cfg.ContentTypeOptions)
			}
			if cfg.ReferrerPolicy != "-" {
				c.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.PermissionsPol != "-" {
				c.Set("Permissions-Policy", cfg.PermissionsPol)
			}
			if cfg.XSSProtection != "-" {
				c.Set("X-XSS-Protection", cfg.XSSProtection)
			}
			if cfg.CrossOriginOpener != "" && cfg.CrossOriginOpener != "-" {
				c.Set("Cross-Origin-Opener-Policy", cfg.CrossOriginOpener)
			}
			if cfg.CrossOriginEmbedder != "" && cfg.CrossOriginEmbedder != "-" {
				c.Set("Cross-Origin-Embedder-Policy", cfg.CrossOriginEmbedder)
			}
			if cfg.CrossOriginResource != "" && cfg.CrossOriginResource != "-" {
				c.Set("Cross-Origin-Resource-Policy", cfg.CrossOriginResource)
			}
			return next(c)
		}
	}
}

// MountSecurityTxt serves /.well-known/security.txt (RFC 9116).
func MountSecurityTxt(a *vayu.App, contact string) *vayu.App {
	a.Get("/.well-known/security.txt", func(c vayu.Ctx) error {
		return c.SendString("Contact: " + contact + "\nExpires: " +
			time.Now().AddDate(1, 0, 0).Format(time.RFC3339) + "\n")
	})
	return a
}

// ---- API keys ----
type APIKeyStore struct {
	mu   sync.RWMutex
	keys map[string]string // hashed key -> owner
}

func NewAPIKeyStore() *APIKeyStore { return &APIKeyStore{keys: map[string]string{}} }

func hashKey(k string) string {
	h := sha256.Sum256([]byte(k))
	return fmt.Sprintf("%x", h)
}

// Create generates a new API key for owner (returned once, stored hashed).
func (s *APIKeyStore) Create(owner string) string {
	raw := make([]byte, 24)
	rand.Read(raw)
	key := "vayu_" + base64.RawURLEncoding.EncodeToString(raw)
	s.mu.Lock()
	s.keys[hashKey(key)] = owner
	s.mu.Unlock()
	return key
}
func (s *APIKeyStore) Verify(key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner, ok := s.keys[hashKey(key)]
	return owner, ok
}
func (s *APIKeyStore) Revoke(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, hashKey(key))
}

// APIKeyAuth middleware (X-API-Key header or Bearer).
func APIKeyAuth(store *APIKeyStore, opts ...APIKeyAuthOption) vayu.Middleware {
	cfg := APIKeyAuthConfig{Header: "X-API-Key", Message: "invalid API key", LocalsKey: "api_owner", Status: 401, FallbackHeader: "Authorization", FallbackScheme: "Bearer"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			key := c.Get(cfg.Header)
			if key == "" && cfg.FallbackHeader != "-" && cfg.FallbackHeader != "" {
				key = c.Get(cfg.FallbackHeader)
				if cfg.FallbackScheme != "" && cfg.FallbackScheme != "-" {
					key = strings.TrimPrefix(key, cfg.FallbackScheme+" ")
				}
			}
			owner, ok := store.Verify(key)
			if !ok {
				status := cfg.Status
				if status == 0 {
					status = 401
				}
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			localsKey := cfg.LocalsKey
			if localsKey == "" {
				localsKey = "api_owner"
			}
			c.Locals(localsKey, owner)
			return next(c)
		}
	}
}

// ---- RBAC ----
type RBAC struct {
	mu    sync.RWMutex
	roles map[string][]string // role -> permissions
}

func NewRBAC() *RBAC { return &RBAC{roles: map[string][]string{}} }
func (r *RBAC) Define(role string, perms ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roles[role] = perms
}
func (r *RBAC) Can(role, perm string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.roles[role] {
		if p == "*" || p == perm {
			return true
		}
		// resource:* wildcard
		if strings.HasSuffix(p, ":*") && strings.HasPrefix(perm, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

// RequirePermission checks Locals["role"] (configurable locals key,
// message, status, Skip/Enabled/ErrorHandler via options).
func RequirePermission(rbac *RBAC, perm string, opts ...RequirePermissionOption) vayu.Middleware {
	cfg := RequirePermissionConfig{LocalsKey: "role", Message: "forbidden: missing %s", Status: 403}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "role"
	}
	if cfg.Message == "" {
		cfg.Message = "forbidden: missing %s"
	}
	if cfg.Status == 0 {
		cfg.Status = 403
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			role, _ := c.Locals(cfg.LocalsKey).(string)
			if !rbac.Can(role, perm) {
				msg := cfg.Message
				if strings.Contains(msg, "%s") {
					msg = fmt.Sprintf(msg, perm)
				}
				return cfg.fail(c, vayu.Err(cfg.Status, msg))
			}
			return next(c)
		}
	}
}

// ---- Brute-force / lockout ----
type Lockout struct {
	MaxAttempts int
	Window      time.Duration
	LockFor     time.Duration
	mu          sync.Mutex
	attempts    map[string][]time.Time
	lockedUntil map[string]time.Time
}

func NewLockout(max int, window, lockFor time.Duration) *Lockout {
	return &Lockout{MaxAttempts: max, Window: window, LockFor: lockFor,
		attempts: map[string][]time.Time{}, lockedUntil: map[string]time.Time{}}
}

// Check returns error if key is locked.
func (l *Lockout) Check(key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.lockedUntil[key]; ok && time.Now().Before(until) {
		return vayu.Err(429, "account locked, try later")
	}
	return nil
}

// Fail records a failed attempt; locks when threshold hit.
func (l *Lockout) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var recent []time.Time
	for _, t := range l.attempts[key] {
		if now.Sub(t) < l.Window {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	l.attempts[key] = recent
	if len(recent) >= l.MaxAttempts {
		l.lockedUntil[key] = now.Add(l.LockFor)
		l.attempts[key] = nil
	}
}
func (l *Lockout) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
	delete(l.lockedUntil, key)
}

// ---- TOTP 2FA (RFC 6238) ----
func TOTPSecret() string {
	raw := make([]byte, 20)
	rand.Read(raw)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

func totpCode(secret string, t time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return ""
	}
	counter := uint64(t.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000)
}

// TOTPVerify checks code with ±1 window tolerance.
func TOTPVerify(secret, code string) bool {
	now := time.Now()
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, now.Add(delta))), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// ---- Password policy ----
type PasswordPolicy struct {
	MinLength     int
	RequireUpper  bool
	RequireLower  bool
	RequireDigit  bool
	RequireSymbol bool
}

func (p PasswordPolicy) Validate(pw string) error {
	if p.MinLength == 0 {
		p.MinLength = 8
	}
	if len(pw) < p.MinLength {
		return fmt.Errorf("password too short (min %d)", p.MinLength)
	}
	var upper, lower, digit, symbol bool
	for _, r := range pw {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	if p.RequireUpper && !upper {
		return fmt.Errorf("password needs uppercase")
	}
	if p.RequireLower && !lower {
		return fmt.Errorf("password needs lowercase")
	}
	if p.RequireDigit && !digit {
		return fmt.Errorf("password needs digit")
	}
	if p.RequireSymbol && !symbol {
		return fmt.Errorf("password needs symbol")
	}
	return nil
}

// ---- Input sanitization / guards ----

// SanitizeHTML escapes HTML (XSS defense for user content).
func SanitizeHTML(s string) string { return html.EscapeString(s) }

// SafePath joins base+user path and rejects traversal and resolved symlink
// escapes. Since it returns a path string, a caller that needs race-free
// access should open the file through OpenSafeFile instead.
func SafePath(base, userPath string) (string, error) {
	clean, err := safeLocalPath(userPath)
	if err != nil {
		return "", err
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	root, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(absBase, clean)
	resolved := joined
	var suffix []string
	for {
		if _, err := os.Lstat(resolved); err == nil {
			resolved, err = filepath.EvalSymlinks(resolved)
			if err != nil {
				return "", err
			}
			break
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(resolved)
		if parent == resolved {
			return "", vayu.Err(403, "path traversal blocked")
		}
		suffix = append(suffix, filepath.Base(resolved))
		resolved = parent
	}
	for i := len(suffix) - 1; i >= 0; i-- {
		resolved = filepath.Join(resolved, suffix[i])
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || (rel != "." && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
		return "", vayu.Err(403, "path traversal blocked")
	}
	return resolved, nil
}

// OpenSafeFile opens a path relative to base while keeping resolution rooted
// at base, including symlink handling. It supports normal OpenFile flags such
// as os.O_RDONLY, os.O_CREATE, and os.O_TRUNC.
func OpenSafeFile(base, userPath string, flags int, perm os.FileMode) (*os.File, error) {
	local, err := safeLocalPath(userPath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	f, openErr := root.OpenFile(local, flags, perm)
	closeErr := root.Close()
	if openErr != nil {
		return nil, openErr
	}
	if closeErr != nil {
		_ = f.Close()
		return nil, closeErr
	}
	return f, nil
}

func safeLocalPath(userPath string) (string, error) {
	clean := filepath.Clean(strings.TrimLeft(filepath.FromSlash(userPath), string(filepath.Separator)))
	if !filepath.IsLocal(clean) {
		return "", vayu.Err(403, "path traversal blocked")
	}
	return clean, nil
}

// SSRFGuard validates outbound URL: blocks private/loopback/link-local.
func SSRFGuard(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("blocked scheme %s", u.Scheme)
	}
	host := u.Hostname()
	ips, err := net.LookupIP(host)
	if err != nil {
		// literal IP?
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return err
		}
	}
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("blocked private address %s", ip)
		}
	}
	return nil
}

// UploadGuard checks extension allowlist + magic bytes for images.
func UploadGuard(filename string, data []byte, allowedExts []string) error {
	ext := strings.ToLower(filepath.Ext(filename))
	ok := false
	for _, e := range allowedExts {
		if ext == e {
			ok = true
		}
	}
	if !ok {
		return vayu.Err(400, "file type not allowed: "+ext)
	}
	// magic checks
	switch ext {
	case ".png":
		if len(data) < 8 || string(data[1:4]) != "PNG" {
			return vayu.Err(400, "invalid PNG")
		}
	case ".jpg", ".jpeg":
		if len(data) < 3 || data[0] != 0xff || data[1] != 0xd8 {
			return vayu.Err(400, "invalid JPEG")
		}
	case ".pdf":
		if len(data) < 4 || string(data[:4]) != "%PDF" {
			return vayu.Err(400, "invalid PDF")
		}
	case ".gif":
		if len(data) < 6 || !strings.HasPrefix(string(data[:6]), "GIF") {
			return vayu.Err(400, "invalid GIF")
		}
	}
	return nil
}

// ---- Webhook signing ----
func SignWebhook(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + fmt.Sprintf("%x", mac.Sum(nil))
}
func VerifyWebhook(secret string, body []byte, signature string) bool {
	expected := SignWebhook(secret, body)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

// ---- Token revocation ----
type TokenBlacklist struct {
	mu     sync.RWMutex
	tokens map[string]time.Time
}

func NewTokenBlacklist() *TokenBlacklist { return &TokenBlacklist{tokens: map[string]time.Time{}} }
func (b *TokenBlacklist) Revoke(token string, expiry time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens[hashKey(token)] = expiry
}
func (b *TokenBlacklist) IsRevoked(token string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	exp, ok := b.tokens[hashKey(token)]
	return ok && time.Now().Before(exp)
}

// ---- Bot detection (heuristic) ----
func BotGuard(opts ...BotGuardOption) vayu.Middleware {
	cfg := BotGuardConfig{Blocklist: []string{"sqlmap", "nikto", "nmap", "masscan", "zgrab", "dirbuster"}, Message: "blocked", Header: "User-Agent", Status: 403}
	for _, o := range opts {
		o(&cfg)
	}
	bad := cfg.Blocklist
	header := cfg.Header
	if header == "" {
		header = "User-Agent"
	}
	status := cfg.Status
	if status == 0 {
		status = 403
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			ua := strings.ToLower(c.Get(header))
			for _, b := range bad {
				if strings.Contains(ua, b) {
					return cfg.fail(c, vayu.Err(status, cfg.Message))
				}
			}
			return next(c)
		}
	}
}

// ---- OAuth2 client (authorization code + PKCE helpers) ----
func PKCEPair() (verifier, challenge string) {
	raw := make([]byte, 32)
	rand.Read(raw)
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return
}

// OAuth2AuthURL builds authorization URL.
func OAuth2AuthURL(authEndpoint, clientID, redirectURI, scope, state, challenge string) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "scope": {scope}, "state": {state},
	}
	if challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	return authEndpoint + "?" + q.Encode()
}

// MountOIDCDiscovery serves /.well-known/openid-configuration.
func MountOIDCDiscovery(a *vayu.App, issuer string) *vayu.App {
	a.Get("/.well-known/openid-configuration", func(c vayu.Ctx) error {
		return c.JSONMap(vayu.Map{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/oauth/authorize",
			"token_endpoint":                   issuer + "/oauth/token",
			"userinfo_endpoint":                issuer + "/oauth/userinfo",
			"jwks_uri":                         issuer + "/.well-known/jwks.json",
			"response_types_supported":         []string{"code"},
			"grant_types_supported":            []string{"authorization_code", "refresh_token", "client_credentials"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	return a
}
