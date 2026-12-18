package config

import (
	"time"

	"github.com/oarkflow/vayu"
)

func init() {
	vayu.RegisterConfig("cache", vayu.Map{
		"driver": vayu.FromEnv("CACHE_DRIVER", "memory"),
		"ttl":    vayu.FromEnv("CACHE_TTL", 5*time.Minute),
		"prefix": vayu.FromEnv("CACHE_PREFIX", "vayu:"),
	})
}
