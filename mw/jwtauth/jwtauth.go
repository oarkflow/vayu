// Package jwtauth verifies HS256 JWTs fail-closed: exp is required,
// alg is pinned (no none/RS256 confusion against the HMAC secret),
// HS256 secrets must be at least 32 bytes by default, and kid-based
// key rotation is supported. Asymmetric verification (EdDSA/ES256)
// plugs in through KeyProvider (implemented separately); this package
// only ever treats provider keys as HMAC secrets when they are
// string/[]byte and alg is HS256.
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
	"github.com/oarkflow/vayu/mw/base"
)

// DefaultMinSecretLength is the minimum HS256 secret length (256-bit).
const DefaultMinSecretLength = 32

// KeyProvider resolves verification keys by kid/alg. W6 asymmetric
// support implements this returning ed25519/ecdsa public keys; HS256
// here accepts only string/[]byte secrets from it.
type KeyProvider interface {
	Key(kid, alg string) (any, error)
}

// KeySet is a kid -> HMAC secret map for rotation: sign with ActiveKID,
// verify against any key still present; remove a kid to retire it.
type KeySet map[string]string

func (ks KeySet) Key(kid, alg string) (any, error) {
	if alg != "HS256" {
		return nil, fmt.Errorf("jwt: unsupported alg %q", alg)
	}
	s, ok := ks[kid]
	if !ok || s == "" {
		return nil, fmt.Errorf("jwt: unknown kid %q", kid)
	}
	return s, nil
}

type VerifyOptions struct {
	Issuer          string // if set, iss must match exactly
	Audience        string // if set, aud must contain it
	RequireIssuer   bool
	RequireAudience bool
	RequireSubject  bool
	MaxAge          time.Duration // if >0, iat required and age capped
	ClockSkew       time.Duration // default 60s when zero via middleware; 0 here = none unless set
	MinSecretLength int           // 0 = DefaultMinSecretLength; negative = explicitly waived
	Keys            KeySet        // kid rotation; token kid required when set
	Provider        KeyProvider   // overrides Keys/Secret lookup
	Now             func() time.Time
}

type Config struct {
	base.Config
	Secret    string
	Keys      KeySet
	ActiveKID string
	Provider  KeyProvider
	Verify    VerifyOptions
	Header    string
	Scheme    string
	LocalsKey string
	Message   string
	Status    int
}

type Option func(*Config)

func Secret(v string) Option               { return func(c *Config) { c.Secret = v } }
func Keys(v KeySet) Option                 { return func(c *Config) { c.Keys = v } }
func ActiveKID(v string) Option            { return func(c *Config) { c.ActiveKID = v } }
func Provider(v KeyProvider) Option        { return func(c *Config) { c.Provider = v } }
func Issuer(v string) Option               { return func(c *Config) { c.Verify.Issuer = v } }
func Audience(v string) Option             { return func(c *Config) { c.Verify.Audience = v } }
func RequireIssuer(v bool) Option          { return func(c *Config) { c.Verify.RequireIssuer = v } }
func RequireAudience(v bool) Option        { return func(c *Config) { c.Verify.RequireAudience = v } }
func RequireSubject(v bool) Option         { return func(c *Config) { c.Verify.RequireSubject = v } }
func MaxAge(v time.Duration) Option        { return func(c *Config) { c.Verify.MaxAge = v } }
func ClockSkew(v time.Duration) Option     { return func(c *Config) { c.Verify.ClockSkew = v } }
func MinSecretLength(v int) Option         { return func(c *Config) { c.Verify.MinSecretLength = v } }
func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func Scheme(v string) Option               { return func(c *Config) { c.Scheme = v } }
func LocalsKey(v string) Option            { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option   { return func(c *Config) { c.Enabled = &v } }
func Message(v string) Option { return func(c *Config) { c.Message = v } }
func Status(v int) Option     { return func(c *Config) { c.Status = v } }

func checkSecretLen(secret string, min int) error {
	if min == 0 {
		min = DefaultMinSecretLength
	}
	if min > 0 && len(secret) < min {
		return fmt.Errorf("jwt: HS256 secret too short (%d bytes, need >= %d)", len(secret), min)
	}
	return nil
}

// JWTSign signs an HS256 JWT. ttl must be non-zero (negative mints an
// already-expired token for tests; zero is refused so a token can
// never silently lack expiry) unless claims already carry exp.
// iat is set if absent. Secret must be >=32 bytes.
func JWTSign(secret string, claims vayu.Map, ttl time.Duration) (string, error) {
	return JWTSignWithKID(secret, "", claims, ttl)
}

func JWTSignWithKID(secret, kid string, claims vayu.Map, ttl time.Duration) (string, error) {
	if err := checkSecretLen(secret, 0); err != nil {
		return "", err
	}
	payload := vayu.Map{}
	for k, v := range claims {
		payload[k] = v
	}
	now := time.Now()
	if _, ok := payload["iat"]; !ok {
		payload["iat"] = now.Unix()
	}
	if ttl != 0 {
		payload["exp"] = now.Add(ttl).Unix()
	} else if _, ok := payload["exp"]; !ok {
		return "", fmt.Errorf("jwt: ttl or exp claim required (non-expiring tokens refused)")
	}
	header := vayu.Map{"alg": "HS256", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// JWTVerify verifies with default options: exp required, HS256 only,
// secret >=32 bytes.
func JWTVerify(secret, token string) (vayu.Map, error) {
	return JWTVerifyWithOptions(secret, token, VerifyOptions{})
}

func numericClaim(claims vayu.Map, name string) (float64, bool, error) {
	v, exists := claims[name]
	if !exists {
		return 0, false, nil
	}
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, true, vayu.Err(401, "invalid "+name+" claim")
	}
	return f, true, nil
}

func audienceMatches(claims vayu.Map, want string) bool {
	switch aud := claims["aud"].(type) {
	case string:
		return aud == want
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok && s == want {
				return true
			}
		}
	case []string:
		for _, s := range aud {
			if s == want {
				return true
			}
		}
	}
	return false
}

func JWTVerifyWithOptions(secret, token string, opts VerifyOptions) (vayu.Map, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, vayu.Err(401, "invalid token")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, vayu.Err(401, "invalid token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg != "HS256" ||
		(header.Typ != "" && header.Typ != "JWT") {
		// Alg pinned: none/RS256/ES256 tokens never reach HMAC compare.
		return nil, vayu.Err(401, "unsupported token header")
	}
	// Resolve secret: provider > kid key set > single secret.
	resolved := secret
	switch {
	case opts.Provider != nil:
		k, err := opts.Provider.Key(header.Kid, header.Alg)
		if err != nil {
			return nil, vayu.Err(401, "unknown signing key")
		}
		switch v := k.(type) {
		case string:
			resolved = v
		case []byte:
			resolved = string(v)
		default:
			return nil, vayu.Err(401, "unsupported signing key type for HS256")
		}
	case len(opts.Keys) > 0:
		if header.Kid == "" {
			return nil, vayu.Err(401, "token kid required")
		}
		s, ok := opts.Keys[header.Kid]
		if !ok || s == "" {
			return nil, vayu.Err(401, "unknown signing key")
		}
		resolved = s
	}
	if resolved == "" {
		return nil, vayu.Err(401, "JWT secret is not configured")
	}
	if err := checkSecretLen(resolved, opts.MinSecretLength); err != nil {
		return nil, vayu.Err(401, "JWT secret is not configured securely")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, vayu.Err(401, "invalid signature")
	}
	mac := hmac.New(sha256.New, []byte(resolved))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(mac.Sum(nil), sig) {
		return nil, vayu.Err(401, "invalid signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, vayu.Err(401, "invalid token")
	}
	var claims vayu.Map
	if err := json.Unmarshal(raw, &claims); err != nil || claims == nil {
		return nil, vayu.Err(401, "invalid claims")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := float64(nowFn().Unix())
	skew := opts.ClockSkew.Seconds()

	exp, hasExp, err := numericClaim(claims, "exp")
	if err != nil {
		return nil, err
	}
	if !hasExp {
		return nil, vayu.Err(401, "token missing exp")
	}
	if exp <= now-skew {
		return nil, vayu.Err(401, "token expired")
	}
	if nbf, has, err := numericClaim(claims, "nbf"); err != nil {
		return nil, err
	} else if has && nbf > now+skew {
		return nil, vayu.Err(401, "token not yet valid")
	}
	iat, hasIat, err := numericClaim(claims, "iat")
	if err != nil {
		return nil, err
	}
	if hasIat && iat > now+skew {
		return nil, vayu.Err(401, "token issued in the future")
	}
	if opts.MaxAge > 0 {
		if !hasIat {
			return nil, vayu.Err(401, "token missing iat")
		}
		if now-iat > opts.MaxAge.Seconds()+skew {
			return nil, vayu.Err(401, "token too old")
		}
	}
	iss, _ := claims["iss"].(string)
	if opts.Issuer != "" && iss != opts.Issuer {
		return nil, vayu.Err(401, "invalid token issuer")
	}
	if opts.RequireIssuer && iss == "" {
		return nil, vayu.Err(401, "token missing iss")
	}
	if opts.Audience != "" && !audienceMatches(claims, opts.Audience) {
		return nil, vayu.Err(401, "invalid token audience")
	}
	if opts.RequireAudience {
		if _, ok := claims["aud"]; !ok {
			return nil, vayu.Err(401, "token missing aud")
		}
	}
	if opts.RequireSubject {
		if sub, _ := claims["sub"].(string); sub == "" {
			return nil, vayu.Err(401, "token missing sub")
		}
	}
	return claims, nil
}

// New validates bearer JWTs, stores claims in Locals, and sets the
// authenticated Principal (sub + claims) for tenant/policy binding.
func New(secret string, opts ...Option) vayu.Middleware {
	cfg := Config{Secret: secret, Header: "Authorization", Scheme: "Bearer", LocalsKey: "claims", Message: "unauthorized", Status: 401}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Verify.Keys == nil {
		cfg.Verify.Keys = cfg.Keys
	}
	if cfg.Verify.Provider == nil {
		cfg.Verify.Provider = cfg.Provider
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
			token := strings.TrimSpace(strings.TrimPrefix(h, prefix))
			claims, err := JWTVerifyWithOptions(cfg.Secret, token, cfg.Verify)
			if err != nil {
				return cfg.Fail(c, err)
			}
			localsKey := cfg.LocalsKey
			if localsKey == "" {
				localsKey = "claims"
			}
			c.Locals(localsKey, claims)
			sub, _ := claims["sub"].(string)
			c.SetPrincipal(vayu.Principal{ID: sub, Claims: claims, Authenticated: true})
			return next(c)
		}
	}
}
