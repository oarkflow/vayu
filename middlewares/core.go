package middlewares

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
)

// Logger logs method, path, status, duration.
// Configurable: LoggerWriter, LoggerFormat("text"|"json"), LoggerSkipPaths, LoggerSkip.
func Logger(opts ...LoggerOption) vayu.Middleware {
	cfg := LoggerConfig{Writer: log.Writer(), Format: "text", TimeFormat: time.RFC3339}
	for _, o := range opts {
		o(&cfg)
	}
	out := cfg.Writer
	var mu sync.Mutex
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			for _, p := range cfg.SkipPaths {
				if c.Path() == p {
					return next(c)
				}
			}
			start := time.Now()
			err := next(c)
			mu.Lock()
			if cfg.Format == "json" {
				fmt.Fprintf(out, "{\"method\":%q,\"path\":%q,\"status\":%d,\"dur_ms\":%d}\n",
					c.Method(), c.Path(), c.StatusCode(), time.Since(start).Milliseconds())
			} else {
				fmt.Fprintf(out, "%s %s %s %d %s\n", time.Now().Format(cfg.TimeFormat),
					c.Method(), c.Path(), c.StatusCode(), time.Since(start).Round(time.Microsecond))
			}
			mu.Unlock()
			return err
		}
	}
}

// Recover recovers handler panics into 500 errors.
func Recover(opts ...RecoverOption) vayu.Middleware {
	cfg := RecoverConfig{Message: "internal server error"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) (err error) {
			if cfg.skipped(c) {
				return next(c)
			}
			defer func() {
				if r := recover(); r != nil {
					if cfg.LogFn != nil {
						cfg.LogFn(r)
					}
					msg := cfg.Message
					if cfg.StackTrace {
						msg = fmt.Sprintf("panic: %v", r)
					}
					status := cfg.Status
					if status == 0 {
						status = 500
					}
					err = cfg.fail(c, vayu.Err(status, msg))
				}
			}()
			return next(c)
		}
	}
}

// CORS adds permissive-by-default CORS headers and answers preflight.
func CORS(origins ...string) vayu.Middleware {
	cfg := CORSConfig{Origins: origins}
	return CORSWithConfig(cfg)
}

// CORSWithConfig is the fully configurable CORS middleware.
func CORSWithConfig(cfg CORSConfig, opts ...CORSOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	allow := "*"
	if len(cfg.Origins) > 0 {
		allow = strings.Join(cfg.Origins, ", ")
	}
	methods := cfg.Methods
	if methods == "" {
		methods = "GET, POST, PUT, PATCH, DELETE, OPTIONS, QUERY, EXCHANGE"
	}
	headers := cfg.Headers
	if headers == "" {
		headers = "Content-Type, Authorization, X-Api-Key, X-Request-Id"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			c.Set("Access-Control-Allow-Origin", allow)
			c.Set("Access-Control-Allow-Methods", methods)
			c.Set("Access-Control-Allow-Headers", headers)
			if cfg.ExposedHeaders != "" {
				c.Set("Access-Control-Expose-Headers", cfg.ExposedHeaders)
			}
			if cfg.Credentials {
				c.Set("Access-Control-Allow-Credentials", "true")
			}
			if cfg.MaxAge > 0 {
				c.Set("Access-Control-Max-Age", fmt.Sprint(cfg.MaxAge))
			}
			if c.Method() == "OPTIONS" && c.Get("Access-Control-Request-Method") != "" {
				status := cfg.PreflightStatus
				if status == 0 {
					status = 204
				}
				c.Status(status)
				return nil
			}
			return next(c)
		}
	}
}

// RequestID sets/propagates X-Request-Id.
func RequestID(opts ...RequestIDOption) vayu.Middleware {
	cfg := RequestIDConfig{Header: "X-Request-Id", LocalsKey: "request_id", TrustIncoming: boolPtr(true)}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			id := ""
			if cfg.TrustIncoming == nil || *cfg.TrustIncoming {
				id = c.Get(cfg.Header)
			}
			if id == "" {
				if cfg.Generator != nil {
					id = cfg.Generator()
				} else {
					var b [16]byte
					_, _ = rand.Read(b[:])
					id = hex.EncodeToString(b[:])
				}
			}
			c.Locals(cfg.LocalsKey, id)
			c.Set(cfg.Header, id)
			return next(c)
		}
	}
}

// SecureHeaders sets common security headers.
func SecureHeaders(opts ...SecureHeadersOption) vayu.Middleware {
	cfg := SecureHeadersConfig{ContentTypeOptions: "nosniff", FrameOptions: "SAMEORIGIN", ReferrerPolicy: "no-referrer",
		HSTS: "max-age=31536000; includeSubDomains"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if cfg.ContentTypeOptions != "-" && cfg.ContentTypeOptions != "" {
				c.Set("X-Content-Type-Options", cfg.ContentTypeOptions)
			}
			if cfg.FrameOptions != "-" {
				c.Set("X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ReferrerPolicy != "-" {
				c.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.HSTS != "-" {
				c.Set("Strict-Transport-Security", cfg.HSTS)
			}
			if cfg.CSP != "" && cfg.CSP != "-" {
				c.Set("Content-Security-Policy", cfg.CSP)
			}
			return next(c)
		}
	}
}

// Compress gzips buffered responses when the client accepts it.
func Compress(opts ...CompressOption) vayu.Middleware {
	cfg := CompressConfig{MinBytes: 1024, Level: gzip.DefaultCompression}
	for _, o := range opts {
		o(&cfg)
	}
	min := cfg.MinBytes
	acceptHeader := cfg.AcceptEncodingHeader
	if acceptHeader == "" {
		acceptHeader = "Accept-Encoding"
	}
	encoding := cfg.Encoding
	if encoding == "" {
		encoding = "gzip"
	}
	level := cfg.Level
	gzPool := &sync.Pool{
		New: func() any {
			gz, _ := gzip.NewWriterLevel(io.Discard, level)
			return gz
		},
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			cc := c
			if err := next(c); err != nil {
				return err
			}
			cc.MaterializeBody()
			if len(cfg.Types) > 0 {
				ct := cc.ContentType()
				ok := false
				for _, t := range cfg.Types {
					if strings.HasPrefix(ct, t) {
						ok = true
						break
					}
				}
				if !ok {
					return nil
				}
			}
			if cc.IsStreaming() || len(cc.ResponseBody()) < min ||
				!strings.Contains(c.Get(acceptHeader), encoding) ||
				cc.HasResponseHeader("Content-Encoding") {
				return nil
			}
			var buf bytes.Buffer
			gz := gzPool.Get().(*gzip.Writer)
			gz.Reset(&buf)
			_, _ = gz.Write(cc.ResponseBody())
			_ = gz.Close()
			gz.Reset(io.Discard)
			gzPool.Put(gz)
			cc.SetResponseBody(buf.Bytes())
			c.Set("Content-Encoding", encoding)
			c.Append("Vary", acceptHeader)
			return nil
		}
	}
}

// RateLimit is a per-IP token-bucket limiter (limit per window).
func RateLimit(limit int, window time.Duration, opts ...RateLimitOption) vayu.Middleware {
	cfg := RateLimitConfig{Limit: limit, Window: window, Message: "rate limit exceeded"}
	for _, o := range opts {
		o(&cfg)
	}
	limit, window = cfg.Limit, cfg.Window
	type bucket struct {
		tokens float64
		last   time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	rate := float64(limit) / window.Seconds()
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			cc := c
			key := cc.RemoteIP()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			if key == "" {
				key = "unknown"
			}
			now := time.Now()
			mu.Lock()
			b := buckets[key]
			if b == nil {
				b = &bucket{tokens: float64(limit), last: now}
				buckets[key] = b
			}
			b.tokens += now.Sub(b.last).Seconds() * rate
			if b.tokens > float64(limit) {
				b.tokens = float64(limit)
			}
			b.last = now
			allowed := b.tokens >= 1
			if allowed {
				b.tokens--
			}
			mu.Unlock()
			if !allowed {
				if cfg.RetryAfterHeader != "-" {
					hdr := cfg.RetryAfterHeader
					if hdr == "" {
						hdr = "Retry-After"
					}
					c.Set(hdr, fmt.Sprint(int(window.Seconds())))
				}
				status := cfg.Status
				if status == 0 {
					status = 429
				}
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

// AuthBearer requires "Authorization: Bearer <token>" for one of tokens.
// For custom header/scheme/message/Skip use AuthBearerWithConfig.
func AuthBearer(tokens ...string) vayu.Middleware {
	return AuthBearerWithConfig(AuthBearerConfig{Tokens: tokens})
}

// AuthBearerWithConfig is the fully configurable bearer-token middleware:
//
//	AuthBearerWithConfig(AuthBearerConfig{Tokens: []string{"s3cret"}},
//	    AuthBearerHeader("X-Auth"), AuthBearerScheme("Token"),
//	    AuthBearerMessage("nope"), AuthBearerSkip(skipHealth))
func AuthBearerWithConfig(cfg AuthBearerConfig, opts ...AuthBearerOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Authorization"
	}
	// Scheme "" means raw token; distinguish unset via Challenge default
	// handling below: callers wanting raw set Scheme explicitly via
	// AuthBearerScheme("") after config — but zero config must default
	// to Bearer, so treat empty+no explicit marker as Bearer unless
	// RawScheme was requested through Challenge="-" + Scheme="".
	// Simpler documented rule: empty Scheme = Bearer. Raw-token users
	// set Scheme to "-" (stripped below).
	scheme := cfg.Scheme
	if scheme == "" {
		scheme = "Bearer"
	}
	if scheme == "-" {
		scheme = ""
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	challenge := cfg.Challenge
	if challenge == "" {
		challenge = scheme
		if challenge == "" {
			challenge = "Bearer"
		}
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			got := c.Get(cfg.Header)
			if scheme != "" {
				got = strings.TrimPrefix(got, scheme+" ")
			}
			for _, t := range cfg.Tokens {
				if t == "" {
					continue
				}
				if subtle.ConstantTimeCompare([]byte(got), []byte(t)) == 1 {
					if cfg.LocalsKey != "" {
						c.Locals(cfg.LocalsKey, got)
					}
					return next(c)
				}
			}
			if challenge != "-" {
				c.Set("WWW-Authenticate", challenge)
			}
			return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
		}
	}
}

// AuthAPIKey requires X-Api-Key header. For custom header/message/Skip
// use AuthAPIKeyWithConfig.
func AuthAPIKey(keys ...string) vayu.Middleware {
	return AuthAPIKeyWithConfig(AuthAPIKeyConfig{Keys: keys})
}

// AuthAPIKeyWithConfig is the fully configurable API-key middleware.
func AuthAPIKeyWithConfig(cfg AuthAPIKeyConfig, opts ...AuthAPIKeyOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "X-Api-Key"
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	challenge := cfg.Challenge
	if challenge == "" {
		challenge = "Bearer"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			got := c.Get(cfg.Header)
			for _, k := range cfg.Keys {
				if k == "" {
					continue
				}
				if subtle.ConstantTimeCompare([]byte(got), []byte(k)) == 1 {
					if cfg.LocalsKey != "" {
						c.Locals(cfg.LocalsKey, got)
					}
					return next(c)
				}
			}
			if challenge != "-" {
				c.Set("WWW-Authenticate", challenge)
			}
			return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
		}
	}
}

// AuthFunc requires validate(c) to return true. For custom
// message/status/challenge/Skip use AuthFuncWithConfig.
func AuthFunc(validate func(c vayu.Ctx) bool) vayu.Middleware {
	return AuthFuncWithConfig(AuthFuncConfig{Validate: validate})
}

// AuthFuncWithConfig is the fully configurable custom-auth middleware.
func AuthFuncWithConfig(cfg AuthFuncConfig, opts ...AuthFuncOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	challenge := cfg.Challenge
	if challenge == "" {
		challenge = "Bearer"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if cfg.Validate == nil || !cfg.Validate(c) {
				if challenge != "-" {
					c.Set("WWW-Authenticate", challenge)
				}
				return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			return next(c)
		}
	}
}

type timeoutCtx struct {
	vayu.Ctx
	mu        sync.Mutex
	committed atomic.Bool
}

func (tc *timeoutCtx) commit() {
	tc.mu.Lock()
	tc.committed.Store(true)
	tc.mu.Unlock()
}

func (tc *timeoutCtx) Status(code int) vayu.Ctx {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.committed.Load() {
		tc.Ctx.Status(code)
	}
	return tc
}
func (tc *timeoutCtx) Set(k, v string) vayu.Ctx {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.committed.Load() {
		tc.Ctx.Set(k, v)
	}
	return tc
}
func (tc *timeoutCtx) Append(k, v string) vayu.Ctx {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.committed.Load() {
		tc.Ctx.Append(k, v)
	}
	return tc
}
func (tc *timeoutCtx) SendString(s string) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.SendString(s)
}
func (tc *timeoutCtx) SendBytes(b []byte) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.SendBytes(b)
}
func (tc *timeoutCtx) JSON(v any) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.JSON(v)
}
func (tc *timeoutCtx) JSONMap(m vayu.Map) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.committed.Load() {
		return nil
	}
	return tc.Ctx.JSONMap(m)
}

// Timeout bounds handler execution via context cancellation. Handlers
// should observe c.Context().Done().
func Timeout(d time.Duration, opts ...TimeoutOption) vayu.Middleware {
	cfg := TimeoutConfig{Duration: d, Message: "handler timeout"}
	for _, o := range opts {
		o(&cfg)
	}
	d = cfg.Duration
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			ctx, cancel := context.WithTimeout(c.Context(), d)
			defer cancel()
			c.SetRequestContext(ctx)
			tc := &timeoutCtx{Ctx: c}
			done := make(chan error, 1)
			go func() { done <- next(tc) }()
			select {
			case err := <-done:
				return err
			case <-ctx.Done():
				tc.commit()
				status := cfg.Status
				if status == 0 {
					status = 504
				}
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
		}
	}
}

// CacheControl sets a Cache-Control header.
func CacheControl(v string, opts ...CacheControlOption) vayu.Middleware {
	cfg := CacheControlConfig{Value: v}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if !cfg.skipped(c) {
				hdr := cfg.Header
				if hdr == "" {
					hdr = "Cache-Control"
				}
				c.Set(hdr, cfg.Value)
			}
			return next(c)
		}
	}
}

// BasicAuth middleware (user:pass pairs).
func BasicAuth(users map[string]string, opts ...BasicAuthOption) vayu.Middleware {
	cfg := BasicAuthConfig{Realm: "vayu", Users: users, LocalsKey: "user"}
	for _, o := range opts {
		o(&cfg)
	}
	users = cfg.Users
	if cfg.Header == "" {
		cfg.Header = "Authorization"
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			h := c.Get(cfg.Header)
			if !strings.HasPrefix(h, "Basic ") {
				c.Set("WWW-Authenticate", `Basic realm="`+cfg.Realm+`"`)
				return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			raw, err := base64.StdEncoding.DecodeString(h[6:])
			if err != nil {
				return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			parts := strings.SplitN(string(raw), ":", 2)
			if len(parts) != 2 || users[parts[0]] != parts[1] {
				return cfg.fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			c.Locals(cfg.LocalsKey, parts[0])
			return next(c)
		}
	}
}

// JWT HS256 sign/verify (zero-dep).
func JWTSign(secret string, claims vayu.Map, ttl time.Duration) (string, error) {
	if secret == "" {
		return "", fmt.Errorf("jwt: signing secret must not be empty")
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := vayu.Map{}
	for k, v := range claims {
		payload[k] = v
	}
	if ttl > 0 {
		payload["exp"] = time.Now().Add(ttl).Unix()
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := header + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func JWTVerify(secret, token string) (vayu.Map, error) {
	if secret == "" {
		return nil, vayu.Err(401, "JWT secret is not configured")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, vayu.Err(401, "invalid token")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, vayu.Err(401, "invalid token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg != "HS256" ||
		(header.Typ != "" && header.Typ != "JWT") {
		return nil, vayu.Err(401, "unsupported token header")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expect := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expect), []byte(parts[2])) {
		return nil, vayu.Err(401, "invalid signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, vayu.Err(401, "invalid token")
	}
	var claims vayu.Map
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, vayu.Err(401, "invalid claims")
	}
	now := float64(time.Now().Unix())
	if exp, exists := claims["exp"]; exists {
		value, ok := exp.(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value <= now {
			return nil, vayu.Err(401, "invalid or expired token")
		}
	}
	if nbf, exists := claims["nbf"]; exists {
		value, ok := nbf.(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value > now {
			return nil, vayu.Err(401, "token not yet valid")
		}
	}
	return claims, nil
}

// JWTAuth middleware; claims in c.Locals("claims").
func JWTAuth(secret string, opts ...JWTAuthOption) vayu.Middleware {
	cfg := JWTAuthConfig{Secret: secret, Header: "Authorization", Scheme: "Bearer", LocalsKey: "claims", Message: "unauthorized", Status: 401}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			h := c.Get(cfg.Header)
			prefix := cfg.Scheme + " "
			if cfg.Scheme != "" && !strings.HasPrefix(h, prefix) {
				msg, status := cfg.Message, cfg.Status
				if msg == "" {
					msg = "unauthorized"
				}
				if status == 0 {
					status = 401
				}
				return cfg.fail(c, vayu.Err(status, msg))
			}
			token := strings.TrimPrefix(h, prefix)
			claims, err := JWTVerify(cfg.Secret, token)
			if err != nil {
				return cfg.fail(c, err)
			}
			c.Locals(cfg.LocalsKey, claims)
			return next(c)
		}
	}
}

// ResponseCache caches GET responses by path for ttl.
func ResponseCache(ttl time.Duration, opts ...ResponseCacheOption) vayu.Middleware {
	cfg := ResponseCacheConfig{TTL: ttl, Methods: []string{"GET"}, HeaderName: "X-Cache", HitValue: "HIT", MissValue: "MISS"}
	for _, o := range opts {
		o(&cfg)
	}
	ttl = cfg.TTL
	type entry struct {
		body []byte
		ct   string
		exp  time.Time
	}
	var mu sync.Mutex
	store := map[string]entry{}
	const maxEntries = 4096
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			methodOK := false
			for _, m := range cfg.Methods {
				if c.Method() == m {
					methodOK = true
				}
			}
			if !methodOK || cfg.skipped(c) {
				return next(c)
			}
			key := c.Path()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			} else {
				// Vary by request target, authority, and headers so query- or
				// identity-dependent responses cannot cross callers. Hash the
				// key so credentials are not retained in the cache map.
				var vary strings.Builder
				vary.WriteString(c.Method())
				vary.WriteByte('\n')
				vary.WriteString(c.Host())
				vary.WriteByte('\n')
				vary.WriteString(c.Path())
				vary.WriteByte('\n')
				vary.Write(c.Body())
				if q, ok := c.(interface{ RawQuery() string }); ok {
					vary.WriteByte('?')
					vary.WriteString(q.RawQuery())
				}
				headers := c.Headers()
				names := make([]string, 0, len(headers))
				for name := range headers {
					names = append(names, strings.ToLower(name))
				}
				sort.Strings(names)
				for _, name := range names {
					vary.WriteByte('\n')
					vary.WriteString(name)
					for _, value := range headers[name] {
						vary.WriteByte(':')
						vary.WriteString(value)
					}
				}
				sum := sha256.Sum256([]byte(vary.String()))
				key = hex.EncodeToString(sum[:])
			}
			mu.Lock()
			if e, ok := store[key]; ok && time.Now().Before(e.exp) {
				mu.Unlock()
				cc := c
				cc.SetContentType(e.ct)
				cc.SetResponseBody(e.body)
				c.Set(cfg.HeaderName, cfg.HitValue)
				return nil
			}
			mu.Unlock()
			if err := next(c); err != nil {
				return err
			}
			if cacheable, ok := c.(interface{ CacheableResponse() bool }); ok && !cacheable.CacheableResponse() {
				c.Set(cfg.HeaderName, cfg.MissValue)
				return nil
			}
			cc := c
			mu.Lock()
			for k, e := range store {
				if !time.Now().Before(e.exp) {
					delete(store, k)
				}
			}
			if _, exists := store[key]; !exists && len(store) >= maxEntries {
				for k := range store {
					delete(store, k)
					break
				}
			}
			store[key] = entry{append([]byte{}, c.ResponseBody()...), cc.ContentType(), time.Now().Add(ttl)}
			mu.Unlock()
			c.Set(cfg.HeaderName, cfg.MissValue)
			return nil
		}
	}
}

// Helmet security headers preset.
func Helmet(opts ...HelmetOption) vayu.Middleware {
	cfg := HelmetConfig{CSP: "default-src 'self'", FrameOptions: "DENY",
		HSTS: "max-age=31536000; includeSubDomains", ContentTypeOptions: "nosniff",
		ReferrerPolicy: "no-referrer", XSSProtection: "0",
		CrossOriginOpener: "same-origin", CrossOriginResource: "same-origin"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			if cfg.ContentTypeOptions != "-" && cfg.ContentTypeOptions != "" {
				c.Set("X-Content-Type-Options", cfg.ContentTypeOptions)
			}
			if cfg.FrameOptions != "-" {
				c.Set("X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ReferrerPolicy != "-" && cfg.ReferrerPolicy != "" {
				c.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.XSSProtection != "-" && cfg.XSSProtection != "" {
				c.Set("X-XSS-Protection", cfg.XSSProtection)
			}
			if cfg.HSTS != "-" {
				c.Set("Strict-Transport-Security", cfg.HSTS)
			}
			if cfg.CSP != "-" && cfg.CSP != "" {
				c.Set("Content-Security-Policy", cfg.CSP)
			}
			if cfg.CrossOriginOpener != "-" && cfg.CrossOriginOpener != "" {
				c.Set("Cross-Origin-Opener-Policy", cfg.CrossOriginOpener)
			}
			if cfg.CrossOriginResource != "-" && cfg.CrossOriginResource != "" {
				c.Set("Cross-Origin-Resource-Policy", cfg.CrossOriginResource)
			}
			if cfg.CrossOriginEmbedder != "-" && cfg.CrossOriginEmbedder != "" {
				c.Set("Cross-Origin-Embedder-Policy", cfg.CrossOriginEmbedder)
			}
			if cfg.PermissionsPolicy != "-" && cfg.PermissionsPolicy != "" {
				c.Set("Permissions-Policy", cfg.PermissionsPolicy)
			}
			return next(c)
		}
	}
}

// IPAllow / IPDeny by exact IP or prefix.
func IPAllow(ips ...string) vayu.Middleware {
	return IPAllowWithConfig(IPAllowConfig{IPs: ips})
}
func IPAllowWithConfig(cfg IPAllowConfig, opts ...IPAllowOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	ips := cfg.IPs
	msg := cfg.Message
	if msg == "" {
		msg = "forbidden"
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
			for _, ip := range ips {
				if c.RemoteIP() == ip || strings.HasPrefix(c.RemoteIP(), ip) {
					return next(c)
				}
			}
			return cfg.fail(c, vayu.Err(status, msg))
		}
	}
}
func IPDeny(ips ...string) vayu.Middleware {
	return IPDenyWithConfig(IPDenyConfig{IPs: ips})
}
func IPDenyWithConfig(cfg IPDenyConfig, opts ...IPDenyOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	ips := cfg.IPs
	msg := cfg.Message
	if msg == "" {
		msg = "forbidden"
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
			for _, ip := range ips {
				if c.RemoteIP() == ip || strings.HasPrefix(c.RemoteIP(), ip) {
					return cfg.fail(c, vayu.Err(status, msg))
				}
			}
			return next(c)
		}
	}
}

// Maintenance mode: 503 + Retry-After for all (except allowPaths).
func Maintenance(retryAfter string, allowPaths ...string) vayu.Middleware {
	return MaintenanceWithConfig(MaintenanceConfig{RetryAfter: retryAfter, AllowPaths: allowPaths})
}
func MaintenanceWithConfig(cfg MaintenanceConfig, opts ...MaintenanceOption) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	retryAfter, allowPaths := cfg.RetryAfter, cfg.AllowPaths
	msg, status := cfg.Message, cfg.Status
	if msg == "" {
		msg = "maintenance"
	}
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			for _, p := range allowPaths {
				if c.Path() == p {
					return next(c)
				}
			}
			if cfg.RetryAfterHeader != "-" {
				hdr := cfg.RetryAfterHeader
				if hdr == "" {
					hdr = "Retry-After"
				}
				c.Set(hdr, retryAfter)
			}
			return cfg.fail(c, vayu.Err(status, msg))
		}
	}
}

// APIVersion extracts version from Accept: application/vnd.api.v2+json
// or X-API-Version header into Locals("apiVersion").
func APIVersion(opts ...APIVersionOption) vayu.Middleware {
	cfg := APIVersionConfig{Header: "X-API-Version", Default: "1", LocalsKey: "apiVersion", AcceptHeader: "Accept"}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			v := c.Get(cfg.Header)
			if v == "" && cfg.AcceptHeader != "-" && cfg.AcceptHeader != "" {
				accept := c.Get(cfg.AcceptHeader)
				if i := strings.Index(accept, ".v"); i >= 0 {
					rest := accept[i+2:]
					end := strings.IndexAny(rest, "+; ")
					if end > 0 {
						v = rest[:end]
					}
				}
			}
			if v == "" {
				v = cfg.Default
			}
			c.Locals(cfg.LocalsKey, v)
			return next(c)
		}
	}
}

// I18n: locale from Accept-Language (configurable header/query/cookie),
// translations map[locale][key]. Locals keys configurable via I18nOption
// or struct fields (Header/LocaleKey/TranslatorKey/QueryParam/CookieName).
type I18n struct {
	Translations  map[string]map[string]string
	Default       string
	Header        string // default Accept-Language
	LocaleKey     string // default locale
	TranslatorKey string // default t
	QueryParam    string
	CookieName    string
}

func (i I18n) Middleware(opts ...I18nOption) vayu.Middleware {
	cfg := I18nConfig{Header: i.Header, LocalsKey: i.LocaleKey,
		TranslatorKey: i.TranslatorKey, QueryParam: i.QueryParam, CookieName: i.CookieName}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Accept-Language"
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "locale"
	}
	if cfg.TranslatorKey == "" {
		cfg.TranslatorKey = "t"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			locale := i.Default
			candidate := ""
			if cfg.QueryParam != "" {
				candidate = c.Query(cfg.QueryParam)
			}
			if candidate == "" && cfg.CookieName != "" {
				candidate = c.Cookie(cfg.CookieName)
			}
			if candidate == "" && cfg.Header != "-" {
				candidate = c.Get(cfg.Header)
			}
			if candidate != "" {
				first := strings.Split(candidate, ",")[0]
				first = strings.Split(first, ";")[0]
				first = strings.TrimSpace(first)
				if _, ok := i.Translations[first]; ok {
					locale = first
				} else if _, ok := i.Translations[strings.Split(first, "-")[0]]; ok {
					locale = strings.Split(first, "-")[0]
				}
			}
			c.Locals(cfg.LocalsKey, locale)
			c.Locals(cfg.TranslatorKey, func(key string) string {
				if m, ok := i.Translations[locale]; ok {
					if v, ok := m[key]; ok {
						return v
					}
				}
				return key
			})
			return next(c)
		}
	}
}

// AuditLog records method/path/status/user via callback.
func AuditLog(fn func(c vayu.Ctx, status int, dur time.Duration), opts ...AuditLogOption) vayu.Middleware {
	cfg := AuditLogConfig{Fn: fn}
	for _, o := range opts {
		o(&cfg)
	}
	fn = cfg.Fn
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) || fn == nil {
				return next(c)
			}
			start := time.Now()
			err := next(c)
			fn(c, c.StatusCode(), time.Since(start))
			return err
		}
	}
}

// HashPassword: iterated SHA-256 with salt (zero-dep; use plugin for
// bcrypt/argon2 in high-security deployments). Format salt$hash.
func HashPassword(password string) string {
	salt := vayu.RandomToken()[:16]
	h := sha256.Sum256([]byte(salt + password))
	for i := 0; i < 100000; i++ {
		h = sha256.Sum256(h[:])
	}
	return salt + "$" + base64.RawURLEncoding.EncodeToString(h[:])
}

func CheckPassword(password, stored string) bool {
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return false
	}
	h := sha256.Sum256([]byte(parts[0] + password))
	for i := 0; i < 100000; i++ {
		h = sha256.Sum256(h[:])
	}
	return hmac.Equal([]byte(base64.RawURLEncoding.EncodeToString(h[:])), []byte(parts[1]))
}

// ConcurrencyLimit bounds concurrent handler executions (worker pool
// semaphore); excess requests get 503.
func ConcurrencyLimit(n int, opts ...ConcurrencyLimitOption) vayu.Middleware {
	cfg := ConcurrencyLimitConfig{Limit: n, Message: "server busy"}
	for _, o := range opts {
		o(&cfg)
	}
	sem := make(chan struct{}, cfg.Limit)
	status := cfg.Status
	if status == 0 {
		status = 503
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				return next(c)
			default:
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
		}
	}
}

// PerIPRateLimit limits requests per IP per window.
func PerIPRateLimit(limit int, window time.Duration, opts ...PerIPRateLimitOption) vayu.Middleware {
	cfg := PerIPRateLimitConfig{Limit: limit, Window: window, Message: "rate limit exceeded"}
	for _, o := range opts {
		o(&cfg)
	}
	limit, window = cfg.Limit, cfg.Window
	type bucket struct {
		count int
		reset time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	status := cfg.Status
	if status == 0 {
		status = 429
	}
	retryAfter := cfg.RetryAfter
	if retryAfter == "" {
		retryAfter = "1"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			key := c.RemoteIP()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			mu.Lock()
			b := buckets[key]
			if b == nil || time.Now().After(b.reset) {
				b = &bucket{reset: time.Now().Add(window)}
				buckets[key] = b
			}
			b.count++
			over := b.count > limit
			mu.Unlock()
			if over {
				if cfg.RetryAfterHeader != "-" {
					hdr := cfg.RetryAfterHeader
					if hdr == "" {
						hdr = "Retry-After"
					}
					c.Set(hdr, retryAfter)
				}
				return cfg.fail(c, vayu.Err(status, cfg.Message))
			}
			return next(c)
		}
	}
}

// StaticPrecompressed serves .gz/.br variants when Accept-Encoding
// allows and the precompressed file exists, else falls back to Static.
func StaticPrecompressed(a *vayu.App, prefix, dir string, opts ...StaticPrecompressedOption) {
	cfg := StaticPrecompressedConfig{AcceptEncodingHeader: "Accept-Encoding",
		Encodings: map[string]string{"br": ".br", "gzip": ".gz"}}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.AcceptEncodingHeader == "" {
		cfg.AcceptEncodingHeader = "Accept-Encoding"
	}
	// Deterministic preference: br before gzip, then others sorted by name length.
	names := []string{"br", "gzip"}
	for name := range cfg.Encodings {
		if name != "br" && name != "gzip" {
			names = append(names, name)
		}
	}
	prefix = "/" + strings.Trim(prefix, "/")
	a.Get(prefix+"/*wildcard", func(c vayu.Ctx) error {
		rel := c.Params("wildcard")
		if !cfg.skipped(c) {
			accept := c.Get(cfg.AcceptEncodingHeader)
			for _, name := range names {
				ext, ok := cfg.Encodings[name]
				if ok && strings.Contains(accept, name) {
					path := dir + "/" + rel + ext
					if data, err := os.ReadFile(path); err == nil {
						cc := c
						cc.Set("Content-Encoding", name)
						cc.Set("Vary", cfg.AcceptEncodingHeader)
						cc.SetResponseBody(data)
						return nil
					}
				}
			}
		}
		return c.SendFile(dir + "/" + rel)
	})
}

// Workflow versioning: definitions carry Version; running executions
// record it. ValidateWorkflowSchema checks required input fields.
func ValidateWorkflowInput(def *vayu.WorkflowDef, input vayu.Map) error {
	for _, field := range def.RequiredInputs {
		if _, ok := input[field]; !ok {
			return vayu.Err(422, "missing workflow input: "+field)
		}
	}
	return nil
}
