// Package config holds application configuration, one file per section.
// Copy this folder into your app and customize; blank-import it:
//
//	import _ "myapp/config"
package config

import "github.com/oarkflow/vayu"

func init() {
	vayu.RegisterConfig("app", vayu.Map{
		"name":  vayu.FromEnv("APP_NAME", "vayu-app"),
		"debug": vayu.FromEnv("APP_DEBUG", false),
		"env":   vayu.FromEnv("APP_ENV", "development"),
		"url":   vayu.FromEnv("APP_URL", "http://localhost:3000"),
	})
}
