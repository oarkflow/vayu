package config

import (
	"time"

	"github.com/oarkflow/vayu"
)

func init() {
	vayu.RegisterConfig("server", vayu.Map{
		"host":    vayu.FromEnv("HOST", "0.0.0.0"),
		"port":    vayu.FromEnv("PORT", 3000),
		"timeout": vayu.FromEnv("TIMEOUT", 30*time.Second),
	})
}
