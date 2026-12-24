package hostguard

import "github.com/oarkflow/vayu"

// HostGuard restricts requests to an allowlist of Host headers.
func New(allowed ...string) vayu.Middleware {
	set := map[string]bool{}
	for _, h := range allowed {
		set[h] = true
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if len(set) > 0 && !set[c.Host()] {
				return vayu.Err(421, "misdirected request")
			}
			return next(c)
		}
	}
}
