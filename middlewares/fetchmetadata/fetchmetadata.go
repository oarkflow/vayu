package fetchmetadata

import "github.com/oarkflow/vayu"

// FetchMetadata enforces Sec-Fetch-Site policy (blocks cross-site non-GET/HEAD).
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			site := c.Get("Sec-Fetch-Site")
			if site == "cross-site" && c.Method() != "GET" && c.Method() != "HEAD" {
				return vayu.Err(403, "cross-site request blocked")
			}
			return next(c)
		}
	}
}
