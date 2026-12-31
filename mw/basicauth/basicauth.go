package basicauth

import (
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw/base"
)

// dummyPBKDF2Hash is a well-formed hash of a random password, used only
// to equalise timing for unknown users.
const dummyPBKDF2Hash = "pbkdf2$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type Config struct {
	base.Config
	Realm string
	Users map[string]string // plaintext, or pbkdf2$... hashes (auto-detected)
	// HashedUsers maps user -> vayu.HashPasswordPBKDF2 hash.
	HashedUsers map[string]string
	// Verify, if set, overrides Users/HashedUsers lookup.
	Verify    func(user, password string) bool
	LocalsKey string
	Header    string
	Message   string
	Status    int
}

type Option func(*Config)

func Realm(v string) Option            { return func(c *Config) { c.Realm = v } }
func Users(v map[string]string) Option { return func(c *Config) { c.Users = v } }
func HashedUsers(v map[string]string) Option {
	return func(c *Config) { c.HashedUsers = v }
}
func Verify(v func(user, password string) bool) Option {
	return func(c *Config) { c.Verify = v }
}
func LocalsKey(v string) Option            { return func(c *Config) { c.LocalsKey = v } }
func Skip(fn func(c vayu.Ctx) bool) Option { return func(c *Config) { c.Skip = fn } }
func ErrorHandler(fn func(c vayu.Ctx, err error) error) Option {
	return func(c *Config) { c.ErrorHandler = fn }
}
func Enabled(v bool) Option   { return func(c *Config) { c.Enabled = &v } }
func Header(v string) Option  { return func(c *Config) { c.Header = v } }
func Message(v string) Option { return func(c *Config) { c.Message = v } }
func Status(v int) Option     { return func(c *Config) { c.Status = v } }

func New(users map[string]string, opts ...Option) vayu.Middleware {
	cfg := Config{Realm: "vayu", Users: users, LocalsKey: "user"}
	for _, o := range opts {
		o(&cfg)
	}
	users = cfg.Users
	if cfg.Header == "" {
		cfg.Header = "Authorization"
	}
	if cfg.Message == "" {
		cfg.Message = "unauthorized"
	}
	if cfg.Status == 0 {
		cfg.Status = 401
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if cfg.Skipped(c) {
				return next(c)
			}
			h := c.Get(cfg.Header)
			if !strings.HasPrefix(h, "Basic ") {
				c.Set("WWW-Authenticate", `Basic realm="`+cfg.Realm+`"`)
				return cfg.failOrErr(c, vayu.Err(cfg.Status, cfg.Message))
			}
			raw, err := base64.StdEncoding.DecodeString(h[6:])
			if err != nil {
				return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			parts := strings.SplitN(string(raw), ":", 2)
			if len(parts) != 2 || !cfg.checkPassword(users, parts[0], parts[1]) {
				c.Set("WWW-Authenticate", `Basic realm="`+cfg.Realm+`"`)
				return cfg.Fail(c, vayu.Err(cfg.Status, cfg.Message))
			}
			c.Locals(cfg.LocalsKey, parts[0])
			return next(c)
		}
	}
}

func (c Config) failOrErr(ctx vayu.Ctx, err error) error { return c.Fail(ctx, err) }

func (cfg Config) checkPassword(users map[string]string, user, password string) bool {
	if cfg.Verify != nil {
		return cfg.Verify(user, password)
	}
	if hash, ok := cfg.HashedUsers[user]; ok {
		return vayu.CheckPasswordPBKDF2(password, hash)
	}
	stored, ok := users[user]
	if !ok {
		// Spend comparable work so unknown users are not trivially
		// distinguishable by response time.
		_ = vayu.CheckPasswordPBKDF2(password, dummyPBKDF2Hash)
		return false
	}
	if strings.HasPrefix(stored, "pbkdf2$") {
		return vayu.CheckPasswordPBKDF2(password, stored)
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(password)) == 1
}
