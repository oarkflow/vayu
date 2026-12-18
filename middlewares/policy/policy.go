package policy

import "github.com/oarkflow/vayu"

// Policy evaluates eval(c) and aborts with 403 Forbidden if denied.
func New(eval func(c vayu.Ctx) (allow bool, reason string)) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if eval != nil {
				if allow, reason := eval(c); !allow {
					if reason == "" {
						reason = "forbidden by policy"
					}
					return vayu.Err(403, reason)
				}
			}
			return next(c)
		}
	}
}
