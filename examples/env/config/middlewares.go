package config

import (
	"time"

	"github.com/oarkflow/vayu"
)

func init() {
	vayu.RegisterConfig("middlewares", vayu.Map{
		"csrf": vayu.Map{
			"cookie_name": vayu.FromEnv("CSRF_COOKIE", "vayu_csrf"),
			"same_site":   vayu.FromEnv("CSRF_SAMESITE", "Lax"),
			"secure":      vayu.FromEnv("CSRF_SECURE", false),
		},
		"request_id": vayu.Map{
			"header": vayu.FromEnv("REQUEST_ID_HEADER", "X-Request-Id"),
		},
		"rate_limit": vayu.Map{
			"limit":  vayu.FromEnv("RATE_LIMIT", 300),
			"window": vayu.FromEnv("RATE_WINDOW", time.Minute),
		},
		// v4.6: Configure(app) covers every middleware; keys are
		// middlewares.<snake_name>.<field>, call-site options override.
		"logger":        vayu.Map{"format": vayu.FromEnv("LOG_FORMAT", "text")},
		"recover":       vayu.Map{"message": vayu.FromEnv("RECOVER_MESSAGE", "internal server error")},
		"compress":      vayu.Map{"min_bytes": vayu.FromEnv("COMPRESS_MIN", 1024)},
		"timeout":       vayu.Map{"duration": vayu.FromEnv("TIMEOUT", 30*time.Second)},
		"cache_control": vayu.Map{"value": vayu.FromEnv("CACHE_CONTROL", "public, max-age=3600")},
		"auth_bearer": vayu.Map{
			"header": vayu.FromEnv("AUTH_HEADER", "Authorization"),
			"scheme": vayu.FromEnv("AUTH_SCHEME", "Bearer"),
		},
		"body_limit":    vayu.Map{"max": vayu.FromEnv("BODY_LIMIT", 1048576)},
		"response_time": vayu.Map{"header": vayu.FromEnv("RESPONSE_TIME_HEADER", "X-Response-Time")},
		"maintenance":   vayu.Map{"enabled": vayu.FromEnv("MAINTENANCE", false)},
	})
}
