package earlydata

import "github.com/oarkflow/vayu"

// EarlyData rejects unsafe HTTP methods carrying Early-Data: 1 with 425 Too Early.
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get("Early-Data") == "1" {
				switch c.Method() {
				case "GET", "HEAD", "OPTIONS":
				default:
					return vayu.Err(425, "too early for 0-RTT unsafe method")
				}
			}
			return next(c)
		}
	}
}
