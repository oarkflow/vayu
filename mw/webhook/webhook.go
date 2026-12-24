package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strconv"
	"time"

	"github.com/oarkflow/vayu"
)

type Config struct {
	SignatureHeader string
	TimestampHeader string
	Tolerance       time.Duration
	Skip            func(c vayu.Ctx) bool
	Enabled         *bool
}

type Option func(*Config)

func SignatureHeader(h string) Option           { return func(c *Config) { c.SignatureHeader = h } }
func TimestampTolerance(d time.Duration) Option { return func(c *Config) { c.Tolerance = d } }
func Enabled(v bool) Option                     { return func(c *Config) { c.Enabled = &v } }

// Sign computes an HMAC-SHA256 webhook signature formatted as "sha256=<hex>".
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + fmt.Sprintf("%x", mac.Sum(nil))
}

// Verify checks an HMAC-SHA256 webhook signature in constant time.
func Verify(secret string, body []byte, signature string) bool {
	expected := Sign(secret, body)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

// WebhookVerify validates HMAC-SHA256 webhook signatures and optional timestamp freshness.
func New(secret string, opts ...Option) vayu.Middleware {
	cfg := Config{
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
			if !Verify(secret, c.Body(), sig) {
				return vayu.Err(401, "invalid webhook signature")
			}
			return next(c)
		}
	}
}
