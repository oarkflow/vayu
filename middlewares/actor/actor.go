package actor

import "github.com/oarkflow/vayu"

// Actor extracts a vayu.Principal and binds it via c.SetPrincipal.
func New(extractor func(c vayu.Ctx) (vayu.Principal, bool)) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if extractor != nil {
				if p, ok := extractor(c); ok {
					c.SetPrincipal(p)
				}
			}
			return next(c)
		}
	}
}
