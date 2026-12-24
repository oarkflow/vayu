package correlationid

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/oarkflow/vayu"
)

// CorrelationID propagates X-Correlation-ID or generates a new random ID.
func New(header ...string) vayu.Middleware {
	hdr := "X-Correlation-ID"
	if len(header) > 0 && header[0] != "" {
		hdr = header[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			id := c.Get(hdr)
			if id == "" {
				var b [16]byte
				_, _ = rand.Read(b[:])
				id = hex.EncodeToString(b[:])
			}
			c.Locals("correlation_id", id)
			c.Set(hdr, id)
			return next(c)
		}
	}
}
