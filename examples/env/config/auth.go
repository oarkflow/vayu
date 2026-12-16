package config

import (
	"time"

	"github.com/sujit/vayu"
)

func init() {
	vayu.RegisterConfig("auth", vayu.Map{
		"secret":      vayu.FromEnv("AUTH_SECRET", ""),
		"session_ttl": vayu.FromEnv("SESSION_TTL", 24*time.Hour),
		"bcrypt_cost": vayu.FromEnv("BCRYPT_COST", 12),
	})
}
