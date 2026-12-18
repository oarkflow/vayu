package vayu

import (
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
}

// LoadFileConfig reads JSON config (missing file = defaults) and
// applies environment overrides.
func LoadFileConfig(path string) (*FileConfig, error) {
	fc := &FileConfig{Addr: ":8080"}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			if err := json.Unmarshal(raw, fc); err != nil {
				return nil, err
			}
		}
	}
	if v := os.Getenv("VAYU_ADDR"); v != "" {
		fc.Addr = v
	}
	if v := os.Getenv("VAYU_CELLS"); v != "" {
		fc.Cells, _ = strconv.Atoi(v)
	}
	if v := os.Getenv("VAYU_REACTOR"); v != "" {
		fc.Reactor = v
	}
	if v := os.Getenv("VAYU_MAX_CONNS"); v != "" {
		fc.MaxConns, _ = strconv.Atoi(v)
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
		AltSvc: fc.AltSvc,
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
	if fc.AdminPath != "" {
		app.MountAdmin(fc.AdminPath)
	}
	if fc.MetricsPath != "" {
		app.Use(app.MetricsMiddleware())
		app.MountMetrics(fc.MetricsPath)
	}
	return nil
}

// ListenConfigured starts HTTP/1.1+2 (TLS if cert set) and HTTP/3 if
// configured, blocking on the main listener.
func (fc *FileConfig) ListenConfigured(app *App) error {
	if fc.HTTP3Addr != "" && fc.TLSCert != "" {
		if err := app.StartHTTP3(fc.HTTP3Addr, fc.TLSCert, fc.TLSKey); err != nil {
			return err
		}
	}
	if fc.TLSCert != "" && !strings.HasPrefix(fc.Addr, "unix:") {
		return app.ListenTLS(fc.Addr, fc.TLSCert, fc.TLSKey)
	}
	return app.Listen(fc.Addr)
}
