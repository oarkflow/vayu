package jwtauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/json"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Secret    string
	Header    string
	Scheme    string
	LocalsKey string
	Message   string
	Status    int
}

type Option func(*Config)

func Secret(v string) Option               { return func(c *Config) { c.Secret = v } }
func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func Scheme(v string) Option               { return func(c *Config) { c.Scheme = v } }
func LocalsKey(v string) Option            { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option  { return func(c *Config) { c.Enabled = &v } }
func Message(v string) Option { return func(c *Config) { c.Message = v } }
func Status(v int) Option    { return func(c *Config) { c.Status = v } }

// JWTSign signs an HS256 JWT token. A positive ttl sets exp in the future;
// zero issues a token with no expiry; a negative ttl issues an
// already-expired token (never a silently non-expiring one).
func JWTSign(secret string, claims vayu.Map, ttl time.Duration) (string, error) {
	if secret == "" {
		return "", fmt.Errorf("jwt: signing secret must not be empty")
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := vayu.Map{}
	for k, v := range claims {
		payload[k] = v
	}
	if ttl != 0 {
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

// JWTVerify verifies an HS256 JWT token and returns its claims.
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

// JWTAuth validates bearer JWTs and stores claims in Locals.
func New(secret string, opts ...Option) vayu.Middleware {
	cfg := Config{Secret: secret, Header: "Authorization", Scheme: "Bearer", LocalsKey: "claims", Message: "unauthorized", Status: 401}
	for _, o := range opts {
		o(&cfg)
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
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
				return cfg.Fail(c, vayu.Err(status, msg))
			}
			token := strings.TrimPrefix(h, prefix)
			claims, err := JWTVerify(cfg.Secret, token)
			if err != nil {
				return cfg.Fail(c, err)
			}
			c.Locals(cfg.LocalsKey, claims)
			return next(c)
		}
	}
}
