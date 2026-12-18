package requesthash

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/oarkflow/vayu"
)

// RequestHash computes a SHA-256 digest of method, path, and body, storing it in c.Locals("request_hash").
func New(setHeader ...bool) vayu.Middleware {
	emitHeader := len(setHeader) > 0 && setHeader[0]
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			h := sha256.New()
			_, _ = h.Write([]byte(c.Method()))
			_, _ = h.Write([]byte{'\n'})
			_, _ = h.Write([]byte(c.Path()))
			_, _ = h.Write([]byte{'\n'})
			_, _ = h.Write(c.Body())
			digest := hex.EncodeToString(h.Sum(nil))
			c.Locals("request_hash", digest)
			if emitHeader {
				c.Set("X-Request-Hash", digest)
			}
			return next(c)
		}
	}
}
