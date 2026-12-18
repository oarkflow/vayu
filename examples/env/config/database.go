package config

import "github.com/oarkflow/vayu"

func init() {
	vayu.RegisterConfig("database", vayu.Map{
		"url": vayu.FromEnv("DATABASE_URL", "sqlite://local.db"),
		"pool": vayu.Map{
			"max": vayu.FromEnv("DB_POOL_MAX", 10),
			"min": vayu.FromEnv("DB_POOL_MIN", 2),
		},
	})
}
