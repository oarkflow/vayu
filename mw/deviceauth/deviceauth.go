// Package deviceauth authenticates devices. NewSigned verifies an
// Ed25519 signature over method, path+query, timestamp, nonce and body
// hash, with a bounded replay cache. The old header-presence check is
// retained as HeaderPresence (deprecated): any client can send a
// header, so it proves nothing about the device.
package deviceauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
)

// Deprecated: header presence is not authentication. Use NewSigned.
func New(header string) vayu.Middleware { return HeaderPresence(header) }

// HeaderPresence only requires a non-empty device header. Deprecated:
// proves nothing; use NewSigned for real device authentication.
func HeaderPresence(header string) vayu.Middleware {
	if header == "" {
		header = "X-Device-Id"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get(header) == "" {
				return vayu.Err(401, "device required")
			}
			c.Locals("device_id", c.Get(header))
			return next(c)
		}
	}
}

type Config struct {
	// Keys maps device ID -> Ed25519 public key.
	Keys map[string]ed25519.PublicKey
	// KeyFunc resolves a device key dynamically (overrides Keys).
	KeyFunc         func(deviceID string) (ed25519.PublicKey, bool)
	HeaderDevice    string        // default X-Device-Id
	HeaderTimestamp string        // default X-Device-Timestamp (unix seconds)
	HeaderNonce     string        // default X-Device-Nonce (hex, >=16 bytes)
	HeaderSignature string        // default X-Device-Signature (hex or base64url)
	Window          time.Duration // default 60s
	MaxNonces       int           // replay cache cap, default 100000
	LocalsKey       string        // default device_id
	Skip            func(c vayu.Ctx) bool
	Enabled         *bool
	Now             func() time.Time
}

type Option func(*Config)

func Keys(v map[string]ed25519.PublicKey) Option { return func(c *Config) { c.Keys = v } }
func Window(v time.Duration) Option              { return func(c *Config) { c.Window = v } }
func Skip(fn func(c vayu.Ctx) bool) Option       { return func(c *Config) { c.Skip = fn } }
func Enabled(v bool) Option                      { return func(c *Config) { c.Enabled = &v } }

// Canonical is the exact string a device signs:
//
//	METHOD\nPATH?QUERY\nTIMESTAMP\nNONCE\nSHA256(body)hex
func Canonical(method, pathQuery, timestamp, nonce string, body []byte) string {
	h := sha256.Sum256(body)
	return strings.ToUpper(method) + "\n" + pathQuery + "\n" + timestamp + "\n" + nonce + "\n" + hex.EncodeToString(h[:])
}

// Sign is a client helper: returns hex signature + headers to send.
func Sign(priv ed25519.PrivateKey, deviceID, method, pathQuery string, body []byte) map[string]string {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	nonce := hex.EncodeToString(raw)
	sig := ed25519.Sign(priv, []byte(Canonical(method, pathQuery, ts, nonce, body)))
	return map[string]string{
		"X-Device-Id": deviceID, "X-Device-Timestamp": ts,
		"X-Device-Nonce": nonce, "X-Device-Signature": hex.EncodeToString(sig),
	}
}

func decodeSig(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, true
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, true
	}
	return nil, false
}

// NewSigned verifies signed device requests and sets the authenticated
// Principal (ID "device:<id>") plus Locals device_id.
func NewSigned(cfg Config, opts ...Option) vayu.Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.HeaderDevice == "" {
		cfg.HeaderDevice = "X-Device-Id"
	}
	if cfg.HeaderTimestamp == "" {
		cfg.HeaderTimestamp = "X-Device-Timestamp"
	}
	if cfg.HeaderNonce == "" {
		cfg.HeaderNonce = "X-Device-Nonce"
	}
	if cfg.HeaderSignature == "" {
		cfg.HeaderSignature = "X-Device-Signature"
	}
	if cfg.Window <= 0 {
		cfg.Window = 60 * time.Second
	}
	if cfg.MaxNonces <= 0 {
		cfg.MaxNonces = 100000
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "device_id"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var mu sync.Mutex
	seen := map[string]time.Time{}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Enabled != nil && !*cfg.Enabled {
				return next(c)
			}
			if cfg.Skip != nil && cfg.Skip(c) {
				return next(c)
			}
			deviceID := strings.TrimSpace(c.Get(cfg.HeaderDevice))
			tsStr := strings.TrimSpace(c.Get(cfg.HeaderTimestamp))
			nonce := strings.TrimSpace(c.Get(cfg.HeaderNonce))
			sig, sigOK := decodeSig(c.Get(cfg.HeaderSignature))
			if deviceID == "" || tsStr == "" || len(nonce) < 32 || !sigOK {
				return vayu.Err(401, "signed device authentication required")
			}
			if nb, err := hex.DecodeString(nonce); err != nil || len(nb) < 16 {
				return vayu.Err(401, "invalid device nonce")
			}
			ts, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil {
				return vayu.Err(401, "invalid device timestamp")
			}
			now := cfg.Now()
			if diff := now.Sub(time.Unix(ts, 0)); diff < -cfg.Window || diff > cfg.Window {
				return vayu.Err(401, "expired device timestamp")
			}
			var pub ed25519.PublicKey
			var ok bool
			if cfg.KeyFunc != nil {
				pub, ok = cfg.KeyFunc(deviceID)
			} else {
				pub, ok = cfg.Keys[deviceID]
			}
			if !ok || len(pub) != ed25519.PublicKeySize {
				return vayu.Err(401, "unknown device")
			}
			pathQuery := c.Path()
			if rq, ok := c.(interface{ RawQuery() string }); ok && rq.RawQuery() != "" {
				pathQuery += "?" + rq.RawQuery()
			}
			msg := Canonical(c.Method(), pathQuery, tsStr, nonce, c.Body())
			if !ed25519.Verify(pub, []byte(msg), sig) {
				return vayu.Err(401, "invalid device signature")
			}
			// Record nonce only after signature verifies.
			key := deviceID + "/" + nonce
			mu.Lock()
			if exp, dup := seen[key]; dup && now.Before(exp) {
				mu.Unlock()
				return vayu.Err(409, "replayed device nonce")
			}
			if len(seen) >= cfg.MaxNonces {
				for k, exp := range seen {
					if !now.Before(exp) {
						delete(seen, k)
					}
				}
				if len(seen) >= cfg.MaxNonces {
					mu.Unlock()
					return vayu.Err(429, "device replay cache full")
				}
			}
			seen[key] = now.Add(2 * cfg.Window)
			mu.Unlock()
			c.Locals(cfg.LocalsKey, deviceID)
			c.SetPrincipal(vayu.Principal{ID: "device:" + deviceID, Authenticated: true,
				Claims: map[string]any{"device_id": deviceID}})
			return next(c)
		}
	}
}
