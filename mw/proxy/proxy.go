package proxy

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
)

type Config struct {
	StripPrefix string
	Timeout     time.Duration
	Skip        func(c vayu.Ctx) bool
	Enabled     *bool
	// ForwardCredentials sends Authorization/Cookie to the upstream.
	// Default false: upstreams are untrusted with caller credentials
	// unless the operator explicitly trusts them (Kavach).
	ForwardCredentials bool
	// Egress restricts upstream dials (allowlist/private denial).
	// Nil = operator-configured upstream, private allowed, pinned IP.
	Egress *vayu.EgressPolicy
}

type Option func(*Config)

func StripPrefix(p string) Option          { return func(c *Config) { c.StripPrefix = p } }
func Timeout(d time.Duration) Option       { return func(c *Config) { c.Timeout = d } }
func Enabled(v bool) Option                { return func(c *Config) { c.Enabled = &v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ForwardCredentials(v bool) Option {
	return func(c *Config) { c.ForwardCredentials = v }
}
func EgressPolicy(p vayu.EgressPolicy) Option { return func(c *Config) { c.Egress = &p } }

// Proxy forwards requests to upstreams using round-robin selection and a pooled HTTP transport.
func New(upstreams []string, opts ...Option) vayu.Middleware {
	cfg := Config{Timeout: 10 * time.Second}
	for _, o := range opts {
		o(&cfg)
	}
	clean := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		if u = strings.TrimRight(strings.TrimSpace(u), "/"); u != "" {
			clean = append(clean, u)
		}
	}
	var rr atomic.Uint64
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			if len(clean) == 0 {
				return vayu.Err(502, "no upstream configured")
			}
			idx := rr.Add(1) - 1
			base := clean[idx%uint64(len(clean))]
			path := c.Path()
			if cfg.StripPrefix != "" {
				path = strings.TrimPrefix(path, cfg.StripPrefix)
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
			}
			hdrs := make(map[string][]string, len(c.Headers())+2)
			for k, vs := range c.Headers() {
				if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Connection") {
					continue
				}
				if !cfg.ForwardCredentials && (strings.EqualFold(k, "Authorization") ||
					strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Proxy-Authorization")) {
					continue
				}
				hdrs[k] = vs
			}
			if ip := c.RemoteIP(); ip != "" {
				if prior := c.Get("X-Forwarded-For"); prior != "" {
					hdrs["X-Forwarded-For"] = []string{prior + ", " + ip}
				} else {
					hdrs["X-Forwarded-For"] = []string{ip}
				}
			}
			if h := c.Host(); h != "" {
				hdrs["X-Forwarded-Host"] = []string{h}
			}
			policy := vayu.EgressPolicy{AllowPrivate: true, MaxBytes: -1}
			if cfg.Egress != nil {
				policy = *cfg.Egress
			}
			resp, err := vayu.SendRawHTTPWithPolicy(c.Context(), policy, c.Method(), base+path, hdrs, c.Body(), cfg.Timeout, nil)
			if err != nil {
				return vayu.Err(502, "upstream error: "+err.Error())
			}
			for k, vs := range resp.Headers {
				if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Connection") {
					continue
				}
				if len(vs) > 0 {
					c.Set(k, vs[0])
				}
			}
			c.Status(resp.Status)
			return c.SendBytes(resp.Body)
		}
	}
}
