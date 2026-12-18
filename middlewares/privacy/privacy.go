package privacy

import "github.com/oarkflow/vayu"

// Privacy records Sec-GPC / DNT signals in Locals and sets privacy response headers.
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get("Sec-GPC") == "1" {
				c.Locals("gpc", true)
			}
			if c.Get("DNT") == "1" {
				c.Locals("dnt", true)
				c.Set("Tk", "N")
			}
			c.Set("Permissions-Policy", "interest-cohort=()")
			return next(c)
		}
	}
}
