package responsecache

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	TTL        time.Duration
	KeyFn      func(c vayu.Ctx) string
	Methods    []string
	HeaderName string
	HitValue   string
	MissValue  string
}

type Option func(*Config)

func TTL(v time.Duration) Option           { return func(c *Config) { c.TTL = v } }
func KeyFn(v func(c vayu.Ctx) string) Option { return func(c *Config) { c.KeyFn = v } }
func Methods(v []string) Option            { return func(c *Config) { c.Methods = v } }
func HeaderName(v string) Option           { return func(c *Config) { c.HeaderName = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option       { return func(c *Config) { c.Enabled = &v } }
func HitValue(v string) Option    { return func(c *Config) { c.HitValue = v } }
func MissValue(v string) Option   { return func(c *Config) { c.MissValue = v } }

// ResponseCache caches GET responses by path/headers for ttl.
func New(ttl time.Duration, opts ...Option) vayu.Middleware {
	cfg := Config{TTL: ttl, Methods: []string{"GET"}, HeaderName: "X-Cache", HitValue: "HIT", MissValue: "MISS"}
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
			if !methodOK || cfg.Skipped(c) {
				return next(c)
			}
			key := c.Path()
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			} else {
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
