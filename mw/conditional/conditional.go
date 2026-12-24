package conditional

import "github.com/oarkflow/vayu"

// Conditional evaluates If-None-Match against response ETag headers and returns 304 when matched.
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if err := next(c); err != nil {
				return err
			}
			if c.Method() != "GET" && c.Method() != "HEAD" {
				return nil
			}
			c.CheckETag()
			return nil
		}
	}
}
