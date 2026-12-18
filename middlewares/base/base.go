package base

import "github.com/oarkflow/vayu"

// Config is embedded by every middleware config to provide uniform Skip,
// ErrorHandler, and Enabled controls.
type Config struct {
	Skip         func(c vayu.Ctx) bool
	ErrorHandler func(c vayu.Ctx, err error) error
	Enabled      *bool
}

// Skipped reports whether the middleware is disabled or skipped for c.
func (b Config) Skipped(c vayu.Ctx) bool {
	if b.Enabled != nil && !*b.Enabled {
		return true
	}
	return b.Skip != nil && b.Skip(c)
}

// Fail routes err through ErrorHandler if configured, otherwise returns err.
func (b Config) Fail(c vayu.Ctx, err error) error {
	if b.ErrorHandler != nil {
		return b.ErrorHandler(c, err)
	}
	return err
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool { return &b }
