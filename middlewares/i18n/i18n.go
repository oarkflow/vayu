package i18n

import (
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/middlewares/base"
)

type Config struct {
	base.Config
	Header        string
	LocalsKey     string
	TranslatorKey string
	QueryParam    string
	CookieName    string
}

type Option func(*Config)

func Header(v string) Option               { return func(c *Config) { c.Header = v } }
func LocalsKey(v string) Option            { return func(c *Config) { c.LocalsKey = v } }
func TranslatorKey(v string) Option        { return func(c *Config) { c.TranslatorKey = v } }
func QueryParam(v string) Option           { return func(c *Config) { c.QueryParam = v } }
func CookieName(v string) Option           { return func(c *Config) { c.CookieName = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option { return func(c *Config) { c.Enabled = &v } }

type I18n struct {
	Translations  map[string]map[string]string
	Default       string
	Header        string
	LocaleKey     string
	TranslatorKey string
	QueryParam    string
	CookieName    string
}

func (i I18n) Middleware(opts ...Option) vayu.Middleware {
	cfg := Config{
		Header: i.Header, LocalsKey: i.LocaleKey,
		TranslatorKey: i.TranslatorKey, QueryParam: i.QueryParam, CookieName: i.CookieName,
	}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Accept-Language"
	}
	if cfg.LocalsKey == "" {
		cfg.LocalsKey = "locale"
	}
	if cfg.TranslatorKey == "" {
		cfg.TranslatorKey = "t"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			locale := i.Default
			candidate := ""
			if cfg.QueryParam != "" {
				candidate = c.Query(cfg.QueryParam)
			}
			if candidate == "" && cfg.CookieName != "" {
				candidate = c.Cookie(cfg.CookieName)
			}
			if candidate == "" && cfg.Header != "-" {
				candidate = c.Get(cfg.Header)
			}
			if candidate != "" {
				first := strings.Split(candidate, ",")[0]
				first = strings.Split(first, ";")[0]
				first = strings.TrimSpace(first)
				if _, ok := i.Translations[first]; ok {
					locale = first
				} else if _, ok := i.Translations[strings.Split(first, "-")[0]]; ok {
					locale = strings.Split(first, "-")[0]
				}
			}
			c.Locals(cfg.LocalsKey, locale)
			c.Locals(cfg.TranslatorKey, func(key string) string {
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
