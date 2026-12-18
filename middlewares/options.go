package middlewares

import "github.com/oarkflow/vayu"

// BaseConfig is shared by every middleware config.
type BaseConfig struct {
	Skip         func(c vayu.Ctx) bool
	ErrorHandler func(c vayu.Ctx, err error) error
	Enabled      *bool
}

func (b BaseConfig) skipped(c vayu.Ctx) bool {
	if b.Enabled != nil && !*b.Enabled {
		return true
	}
	return b.Skip != nil && b.Skip(c)
}

func (b BaseConfig) fail(c vayu.Ctx, err error) error {
	if b.ErrorHandler != nil {
		return b.ErrorHandler(c, err)
	}
	return err
}

func boolPtr(b bool) *bool { return &b }
