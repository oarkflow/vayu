package vayu

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"time"

	"github.com/sujit/vayu/json"
)

// BasicAuth middleware (user:pass pairs).
func BasicAuth(users map[string]string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			h := c.Get("Authorization")
			if !strings.HasPrefix(h, "Basic ") {
				c.Set("WWW-Authenticate", `Basic realm="vayu"`)
				return Err(401, "unauthorized")
			}
			raw, err := base64.StdEncoding.DecodeString(h[6:])
			if err != nil {
				return Err(401, "unauthorized")
			}
			parts := strings.SplitN(string(raw), ":", 2)
			if len(parts) != 2 || users[parts[0]] != parts[1] {
				return Err(401, "unauthorized")
			}
			c.Locals("user", parts[0])
			return next(c)
		}
	}
}

// JWT HS256 sign/verify (zero-dep).
func JWTSign(secret string, claims Map, ttl time.Duration) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := Map{}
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

func JWTVerify(secret, token string) (Map, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, Err(401, "invalid token")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expect := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expect), []byte(parts[2])) {
		return nil, Err(401, "invalid signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, Err(401, "invalid token")
	}
	var claims Map
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, Err(401, "invalid claims")
	}
	if exp, ok := claims["exp"].(float64); ok && time.Now().Unix() > int64(exp) {
		return nil, Err(401, "token expired")
	}
	return claims, nil
}

// JWTAuth middleware; claims in c.Locals("claims").
func JWTAuth(secret string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			h := c.Get("Authorization")
			if !strings.HasPrefix(h, "Bearer ") {
				return Err(401, "unauthorized")
			}
			claims, err := JWTVerify(secret, h[7:])
			if err != nil {
				return err
			}
			c.Locals("claims", claims)
			return next(c)
		}
	}
}

// ResponseCache caches GET responses by path for ttl.
func ResponseCache(ttl time.Duration) Middleware {
	type entry struct {
		body []byte
		ct   string
		exp  time.Time
	}
	var mu sync.Mutex
	store := map[string]entry{}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if c.Method() != "GET" {
				return next(c)
			}
			key := c.Path()
			mu.Lock()
			if e, ok := store[key]; ok && time.Now().Before(e.exp) {
				mu.Unlock()
				cc := c.(*ctx)
				cc.contentType = e.ct
				cc.respBody = e.body
				c.Set("X-Cache", "HIT")
				return nil
			}
			mu.Unlock()
			if err := next(c); err != nil {
				return err
			}
			cc := c.(*ctx)
			mu.Lock()
			store[key] = entry{append([]byte{}, c.ResponseBody()...), cc.contentType, time.Now().Add(ttl)}
			mu.Unlock()
			c.Set("X-Cache", "MISS")
			return nil
		}
	}
}

// Helmet security headers preset.
func Helmet() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			c.Set("X-Content-Type-Options", "nosniff")
			c.Set("X-Frame-Options", "DENY")
			c.Set("Referrer-Policy", "no-referrer")
			c.Set("X-XSS-Protection", "0")
			c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			c.Set("Content-Security-Policy", "default-src 'self'")
			c.Set("Cross-Origin-Opener-Policy", "same-origin")
			c.Set("Cross-Origin-Resource-Policy", "same-origin")
			return next(c)
		}
	}
}

// IPAllow / IPDeny by exact IP or prefix.
func IPAllow(ips ...string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			for _, ip := range ips {
				if c.RemoteIP() == ip || strings.HasPrefix(c.RemoteIP(), ip) {
					return next(c)
				}
			}
			return Err(403, "forbidden")
		}
	}
}
func IPDeny(ips ...string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			for _, ip := range ips {
				if c.RemoteIP() == ip || strings.HasPrefix(c.RemoteIP(), ip) {
					return Err(403, "forbidden")
				}
			}
			return next(c)
		}
	}
}

// Maintenance mode: 503 + Retry-After for all (except allowPaths).
func Maintenance(retryAfter string, allowPaths ...string) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			for _, p := range allowPaths {
				if c.Path() == p {
					return next(c)
				}
			}
			c.Set("Retry-After", retryAfter)
			return Err(503, "maintenance")
		}
	}
}

// APIVersion extracts version from Accept: application/vnd.api.v2+json
// or X-API-Version header into Locals("apiVersion").
func APIVersion() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			v := c.Get("X-API-Version")
			if v == "" {
				accept := c.Get("Accept")
				if i := strings.Index(accept, ".v"); i >= 0 {
					rest := accept[i+2:]
					end := strings.IndexAny(rest, "+; ")
					if end > 0 {
						v = rest[:end]
					}
				}
			}
			if v == "" {
				v = "1"
			}
			c.Locals("apiVersion", v)
			return next(c)
		}
	}
}

// I18n: locale from Accept-Language, translations map[locale][key].
type I18n struct {
	Translations map[string]map[string]string
	Default      string
}

func (i I18n) Middleware() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			locale := i.Default
			if al := c.Get("Accept-Language"); al != "" {
				first := strings.Split(al, ",")[0]
				first = strings.Split(first, ";")[0]
				if _, ok := i.Translations[first]; ok {
					locale = first
				} else if _, ok := i.Translations[strings.Split(first, "-")[0]]; ok {
					locale = strings.Split(first, "-")[0]
				}
			}
			c.Locals("locale", locale)
			c.Locals("t", func(key string) string {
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
func AuditLog(fn func(c Ctx, status int, dur time.Duration)) Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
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
	salt := randomToken()[:16]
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
