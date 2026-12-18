package favicon

import "github.com/oarkflow/vayu"

// Favicon handles /favicon.ico with 204 No Content.
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Path() == "/favicon.ico" {
				c.Status(204)
				return nil
			}
			return next(c)
		}
	}
}
