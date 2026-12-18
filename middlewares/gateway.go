package middlewares

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu"
)

// ---- Decompress ----

type DecompressConfig struct {
	MaxBytes int64
	Skip     func(c vayu.Ctx) bool
	Enabled  *bool
}

type DecompressOption func(*DecompressConfig)

func DecompressMaxBytes(n int64) DecompressOption {
	return func(c *DecompressConfig) { c.MaxBytes = n }
}
func DecompressEnabled(v bool) DecompressOption {
	return func(c *DecompressConfig) { c.Enabled = &v }
}

// Decompress inflates gzip/deflate request bodies up to MaxBytes (default 10 MiB).
func Decompress(opts ...DecompressOption) vayu.Middleware {
	cfg := DecompressConfig{MaxBytes: 10 << 20}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			enc := strings.ToLower(strings.TrimSpace(c.Get("Content-Encoding")))
			if enc != "gzip" && enc != "deflate" {
				return next(c)
			}
			raw := c.Body()
			if len(raw) == 0 {
				return next(c)
			}
			var r io.ReadCloser
			var err error
			if enc == "gzip" {
				r, err = gzip.NewReader(bytes.NewReader(raw))
				if err != nil {
					return vayu.Err(400, "invalid gzip body")
				}
			} else {
				r = flate.NewReader(bytes.NewReader(raw))
			}
			defer r.Close()
			limited := io.LimitReader(r, cfg.MaxBytes+1)
			out, err := io.ReadAll(limited)
			if err != nil {
				return vayu.Err(400, "corrupt compressed body")
			}
			if int64(len(out)) > cfg.MaxBytes {
				return vayu.Err(413, "decompressed body exceeds limit")
			}
			c.SetBody(out)
			c.SetRequestHeader("Content-Encoding", "")
			return next(c)
		}
	}
}

// ---- Proxy ----

type ProxyConfig struct {
	StripPrefix string
	Timeout     time.Duration
	Skip        func(c vayu.Ctx) bool
	Enabled     *bool
}

type ProxyOption func(*ProxyConfig)

func ProxyStripPrefix(p string) ProxyOption { return func(c *ProxyConfig) { c.StripPrefix = p } }
func ProxyTimeout(d time.Duration) ProxyOption {
	return func(c *ProxyConfig) { c.Timeout = d }
}
func ProxyEnabled(v bool) ProxyOption { return func(c *ProxyConfig) { c.Enabled = &v } }

// Proxy forwards requests to upstreams using round-robin selection and a pooled HTTP transport.
func Proxy(upstreams []string, opts ...ProxyOption) vayu.Middleware {
	cfg := ProxyConfig{Timeout: 10 * time.Second}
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
			resp, err := vayu.SendRawHTTP(c.Context(), c.Method(), base+path, hdrs, c.Body(), cfg.Timeout, nil)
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

// ---- WebhookVerify ----

type WebhookVerifyConfig struct {
	SignatureHeader string
	TimestampHeader string
	Tolerance       time.Duration
	Skip            func(c vayu.Ctx) bool
	Enabled         *bool
}

type WebhookVerifyOption func(*WebhookVerifyConfig)

func WebhookSignatureHeader(h string) WebhookVerifyOption {
	return func(c *WebhookVerifyConfig) { c.SignatureHeader = h }
}
func WebhookTimestampTolerance(d time.Duration) WebhookVerifyOption {
	return func(c *WebhookVerifyConfig) { c.Tolerance = d }
}
func WebhookVerifyEnabled(v bool) WebhookVerifyOption {
	return func(c *WebhookVerifyConfig) { c.Enabled = &v }
}

// WebhookVerify validates HMAC-SHA256 webhook signatures and optional timestamp freshness.
func WebhookVerify(secret string, opts ...WebhookVerifyOption) vayu.Middleware {
	cfg := WebhookVerifyConfig{
		SignatureHeader: "X-Webhook-Signature",
	}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			sig := c.Get(cfg.SignatureHeader)
			if sig == "" {
				sig = c.Get("X-Hub-Signature-256")
			}
			if sig == "" {
				return vayu.Err(401, "missing webhook signature")
			}
			if cfg.Tolerance > 0 && cfg.TimestampHeader != "" {
				tsRaw := c.Get(cfg.TimestampHeader)
				ts, err := strconv.ParseInt(tsRaw, 10, 64)
				if err != nil {
					return vayu.Err(401, "invalid webhook timestamp")
				}
				diff := time.Since(time.Unix(ts, 0))
				if diff < -cfg.Tolerance || diff > cfg.Tolerance {
					return vayu.Err(401, "webhook timestamp expired")
				}
			}
			if !VerifyWebhook(secret, c.Body(), sig) {
				return vayu.Err(401, "invalid webhook signature")
			}
			return next(c)
		}
	}
}

// ---- Tenant & Actor ----

type TenantConfig struct {
	Header    string
	Query     string
	LocalsKey string
	Required  bool
	Skip      func(c vayu.Ctx) bool
	Enabled   *bool
}

type TenantOption func(*TenantConfig)

func TenantHeader(h string) TenantOption   { return func(c *TenantConfig) { c.Header = h } }
func TenantQuery(q string) TenantOption    { return func(c *TenantConfig) { c.Query = q } }
func TenantRequired(req bool) TenantOption { return func(c *TenantConfig) { c.Required = req } }
func TenantEnabled(v bool) TenantOption    { return func(c *TenantConfig) { c.Enabled = &v } }

// Tenant extracts the tenant identifier into c.Locals("tenant", id).
func Tenant(opts ...TenantOption) vayu.Middleware {
	cfg := TenantConfig{
		Header:    "X-Tenant-ID",
		Query:     "tenant",
		LocalsKey: "tenant",
	}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			id := c.Get(cfg.Header)
			if id == "" && cfg.Query != "" {
				id = c.Query(cfg.Query)
			}
			if id == "" && cfg.Required {
				return vayu.Err(400, "missing tenant identifier")
			}
			if id != "" {
				c.Locals(cfg.LocalsKey, id)
			}
			return next(c)
		}
	}
}

// Actor extracts a vayu.Principal and binds it via c.SetPrincipal.
func Actor(extractor func(c vayu.Ctx) (vayu.Principal, bool)) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if extractor != nil {
				if p, ok := extractor(c); ok {
					c.SetPrincipal(p)
				}
			}
			return next(c)
		}
	}
}

// ---- RequestHash & RequestDedup ----

// RequestHash computes a SHA-256 digest of method, path, and body, storing it in c.Locals("request_hash").
func RequestHash(setHeader ...bool) vayu.Middleware {
	emitHeader := len(setHeader) > 0 && setHeader[0]
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			h := sha256.New()
			_, _ = h.Write([]byte(c.Method()))
			_, _ = h.Write([]byte{'\n'})
			_, _ = h.Write([]byte(c.Path()))
			_, _ = h.Write([]byte{'\n'})
			_, _ = h.Write(c.Body())
			digest := hex.EncodeToString(h.Sum(nil))
			c.Locals("request_hash", digest)
			if emitHeader {
				c.Set("X-Request-Hash", digest)
			}
			return next(c)
		}
	}
}

// RequestDedup suppresses duplicate requests within ttl using X-Idempotency-Key or request_hash.
func RequestDedup(ttl time.Duration) vayu.Middleware {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	var mu sync.Mutex
	seen := make(map[string]time.Time, 256)

	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			key := c.Get("X-Idempotency-Key")
			if key == "" {
				if h, ok := c.Locals("request_hash").(string); ok {
					key = h
				}
			}
			if key == "" {
				sum := sha256.Sum256(append([]byte(c.Method()+":"+c.Path()+":"), c.Body()...))
				key = hex.EncodeToString(sum[:])
			}
			now := time.Now()
			mu.Lock()
			if exp, dup := seen[key]; dup && now.Before(exp) {
				mu.Unlock()
				return vayu.Err(409, "duplicate request suppressed")
			}
			if len(seen) >= 16384 {
				for k, exp := range seen {
					if !now.Before(exp) {
						delete(seen, k)
					}
				}
			}
			seen[key] = now.Add(ttl)
			mu.Unlock()
			return next(c)
		}
	}
}

// ---- Policy ----

// Policy evaluates eval(c) and aborts with 403 Forbidden if denied.
func Policy(eval func(c vayu.Ctx) (allow bool, reason string)) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if eval != nil {
				if allow, reason := eval(c); !allow {
					if reason == "" {
						reason = "forbidden by policy"
					}
					return vayu.Err(403, reason)
				}
			}
			return next(c)
		}
	}
}

// ---- AcceptQuery ----

// AcceptQuery overrides the Accept request header from a query parameter (default "_format").
func AcceptQuery(param ...string) vayu.Middleware {
	key := "_format"
	if len(param) > 0 && param[0] != "" {
		key = param[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			switch strings.ToLower(c.Query(key)) {
			case "json":
				c.SetRequestHeader("Accept", "application/json")
			case "xml":
				c.SetRequestHeader("Accept", "application/xml")
			case "html":
				c.SetRequestHeader("Accept", "text/html")
			case "text", "txt":
				c.SetRequestHeader("Accept", "text/plain")
			}
			return next(c)
		}
	}
}

// ---- Privacy ----

// Privacy records Sec-GPC / DNT signals in Locals and sets privacy response headers.
func Privacy() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get("Sec-GPC") == "1" {
				c.Locals("gpc", true)
			}
			if c.Get("DNT") == "1" {
				c.Locals("dnt", true)
				c.Set("Tk", "N")
			}
			c.Set("Permissions-Policy", "interest-cohort=()")
			return next(c)
		}
	}
}
