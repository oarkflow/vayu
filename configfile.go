package vayu

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/vayu/json"
)

// File/env configuration for deployments.
//
// JSON config example:
//   {"addr": ":8080", "cells": 4, "reactor": "epoll", "maxConns": 10000,
//    "readTimeoutSec": 10, "adminPath": "/admin", "metricsPath": "/metrics",
//    "journalDir": "data/journal", "kvPath": "data/kv.json",
//    "credentialsPath": "data/creds.json", "credentialsKeyEnv": "VAYU_CRED_KEY",
//    "tlsCert": "cert.pem", "tlsKey": "key.pem", "http3Addr": ":8443"}
//
// Environment overrides: VAYU_ADDR, VAYU_CELLS, VAYU_REACTOR,
// VAYU_MAX_CONNS, VAYU_ADMIN_PATH, VAYU_METRICS_PATH, VAYU_HTTP3_ADDR.

type FileConfig struct {
	Addr              string `json:"addr"`
	Cells             int    `json:"cells"`
	Reactor           string `json:"reactor"`
	MaxConns          int    `json:"maxConns"`
	ListenBacklog     int    `json:"listenBacklog"`
	Acceptors         int    `json:"acceptors"`
	ReadTimeoutSec    int    `json:"readTimeoutSec"`
	WriteTimeoutSec   int    `json:"writeTimeoutSec"`
	IdleTimeoutSec    int    `json:"idleTimeoutSec"`
	AdminPath         string `json:"adminPath"`
	MetricsPath       string `json:"metricsPath"`
	JournalDir        string `json:"journalDir"`
	KVPath            string `json:"kvPath"`
	CredentialsPath   string `json:"credentialsPath"`
	CredentialsKeyEnv string `json:"credentialsKeyEnv"`
	TLSCert           string `json:"tlsCert"`
	TLSKey            string `json:"tlsKey"`
	HTTP3Addr         string `json:"http3Addr"`
	AltSvc            string `json:"altSvc"`
	// Hardened/HardenedNoAuth/AllowPlainHTTP mirror Config. The auth
	// secret itself is never read from JSON: AuthSecretEnv names the
	// environment variable holding it (default VAYU_AUTH_SECRET,
	// falling back to AUTH_SECRET).
	Hardened       bool   `json:"hardened"`
	HardenedNoAuth bool   `json:"hardenedNoAuth"`
	AllowPlainHTTP bool   `json:"allowPlainHTTP"`
	AuthSecretEnv  string `json:"authSecretEnv"`
	// AllowUnknownKeys opts out of strict decoding (unknown or
	// misspelled keys are then ignored instead of failing load).
	AllowUnknownKeys bool `json:"allowUnknownKeys"`
}

// FileConfigOptions controls LoadFileConfigOpts.
type FileConfigOptions struct {
	AllowUnknownKeys bool
}

// FileConfigOption configures LoadFileConfigOpts.
type FileConfigOption func(*FileConfigOptions)

func FileConfigAllowUnknownKeys(v bool) FileConfigOption {
	return func(o *FileConfigOptions) { o.AllowUnknownKeys = v }
}

// LoadFileConfig reads JSON config (missing file = defaults) and
// applies environment overrides. Decoding is strict: an unknown or
// misspelled key is an error, not silently ignored. Opt out with
// "allowUnknownKeys": true in the file, VAYU_ALLOW_UNKNOWN_CONFIG_KEYS=1,
// or LoadFileConfigOpts(path, FileConfigAllowUnknownKeys(true)).
func LoadFileConfig(path string) (*FileConfig, error) {
	return LoadFileConfigOpts(path)
}

// LoadFileConfigOpts is LoadFileConfig with options.
func LoadFileConfigOpts(path string, opts ...FileConfigOption) (*FileConfig, error) {
	var o FileConfigOptions
	for _, fn := range opts {
		fn(&o)
	}
	fc := &FileConfig{Addr: ":8080"}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			allowUnknown := o.AllowUnknownKeys ||
				os.Getenv("VAYU_ALLOW_UNKNOWN_CONFIG_KEYS") == "1"
			if !allowUnknown {
				// Peek: the file itself may opt out.
				var peek struct {
					AllowUnknownKeys bool `json:"allowUnknownKeys"`
				}
				_ = json.Unmarshal(raw, &peek)
				allowUnknown = peek.AllowUnknownKeys
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			if !allowUnknown {
				dec.DisallowUnknownFields()
			}
			if err := dec.Decode(fc); err != nil {
				return nil, fmt.Errorf("vayu: config file %s: %w", path, err)
			}
		}
	}
	if v := os.Getenv("VAYU_ADDR"); v != "" {
		fc.Addr = v
	}
	if v := os.Getenv("VAYU_CELLS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("vayu: VAYU_CELLS=%q is not an integer", v)
		}
		fc.Cells = n
	}
	if v := os.Getenv("VAYU_REACTOR"); v != "" {
		fc.Reactor = v
	}
	if v := os.Getenv("VAYU_MAX_CONNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("vayu: VAYU_MAX_CONNS=%q is not an integer", v)
		}
		fc.MaxConns = n
	}
	if v := os.Getenv("VAYU_ADMIN_PATH"); v != "" {
		fc.AdminPath = v
	}
	if v := os.Getenv("VAYU_METRICS_PATH"); v != "" {
		fc.MetricsPath = v
	}
	if v := os.Getenv("VAYU_HTTP3_ADDR"); v != "" {
		fc.HTTP3Addr = v
	}
	return fc, nil
}

// AppConfig converts to vayu.Config.
func (fc *FileConfig) AppConfig() Config {
	cfg := Config{
		Cells: fc.Cells, Reactor: fc.Reactor, MaxConns: fc.MaxConns,
		ListenBacklog: fc.ListenBacklog, Acceptors: fc.Acceptors,
		AltSvc: fc.AltSvc, Hardened: fc.Hardened,
		HardenedNoAuth: fc.HardenedNoAuth, AllowPlainHTTP: fc.AllowPlainHTTP,
		AllowUnknownConfigKeys: fc.AllowUnknownKeys,
	}
	secretEnv := fc.AuthSecretEnv
	if secretEnv == "" {
		secretEnv = "VAYU_AUTH_SECRET"
	}
	cfg.AuthSecret = os.Getenv(secretEnv)
	if cfg.AuthSecret == "" {
		cfg.AuthSecret = os.Getenv("AUTH_SECRET")
	}
	if fc.ReadTimeoutSec > 0 {
		cfg.ReadTimeout = time.Duration(fc.ReadTimeoutSec) * time.Second
	}
	if fc.WriteTimeoutSec > 0 {
		cfg.WriteTimeout = time.Duration(fc.WriteTimeoutSec) * time.Second
	}
	if fc.IdleTimeoutSec > 0 {
		cfg.IdleTimeout = time.Duration(fc.IdleTimeoutSec) * time.Second
	}
	return cfg
}

// Apply wires journal/KV/credentials/admin/metrics from the file config.
func (fc *FileConfig) Apply(app *App) error {
	if fc.JournalDir != "" {
		if err := app.EnableJournal(fc.JournalDir); err != nil {
			return err
		}
	}
	if fc.KVPath != "" {
		if _, err := app.OpenKV(fc.KVPath); err != nil {
			return err
		}
	}
	if fc.CredentialsPath != "" {
		keyEnv := fc.CredentialsKeyEnv
		if keyEnv == "" {
			keyEnv = "VAYU_CRED_KEY"
		}
		if err := app.OpenCredentialStore(fc.CredentialsPath, os.Getenv(keyEnv)); err != nil {
			return err
		}
	}
	if fc.MetricsPath != "" {
		// Use() before any route registration (late Use() misses
		// earlier routes and is a startup error under Hardened).
		app.Use(app.MetricsMiddleware())
	}
	if fc.AdminPath != "" {
		app.MountAdmin(fc.AdminPath)
	}
	if fc.MetricsPath != "" {
		app.MountMetrics(fc.MetricsPath)
	}
	return nil
}

// ListenConfigured starts HTTP/1.1+2 (TLS if cert set) and HTTP/3 if
// configured, blocking on the main listener. A half-configured TLS
// pair (cert without key or vice versa) is an error, never a silent
// fall back to plain HTTP; under Hardened, plain HTTP additionally
// requires AllowPlainHTTP.
func (fc *FileConfig) ListenConfigured(app *App) error {
	if (fc.TLSCert == "") != (fc.TLSKey == "") {
		return errors.New("vayu: tlsCert and tlsKey must be set together; refusing to fall back to plain HTTP")
	}
	if fc.HTTP3Addr != "" && fc.TLSCert != "" {
		if err := app.StartHTTP3(fc.HTTP3Addr, fc.TLSCert, fc.TLSKey); err != nil {
			return err
		}
	}
	if fc.TLSCert != "" && !strings.HasPrefix(fc.Addr, "unix:") {
		return app.ListenTLS(fc.Addr, fc.TLSCert, fc.TLSKey)
	}
	if app.cfg.Hardened && !app.cfg.AllowPlainHTTP && !strings.HasPrefix(fc.Addr, "unix:") {
		return errors.New("vayu: refusing to serve plain HTTP under Hardened: " +
			"set tlsCert/tlsKey, or allowPlainHTTP to acknowledge plain HTTP")
	}
	return app.Listen(fc.Addr)
}
