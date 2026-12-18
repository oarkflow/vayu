package deviceauth

import "github.com/oarkflow/vayu"

// DeviceAuth requires a device fingerprint header and stores it in locals.
func New(header string) vayu.Middleware {
	if header == "" {
		header = "X-Device-Id"
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.Get(header) == "" {
				return vayu.Err(401, "device required")
			}
			c.Locals("device_id", c.Get(header))
			return next(c)
		}
	}
}
