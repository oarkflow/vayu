package contentdigest

import (
	"crypto/sha256"
	"encoding/base64"

	"github.com/oarkflow/vayu"
)

// ContentDigest verifies the Content-Digest sha-256 header when present.
func New() vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if d := c.Get("Content-Digest"); d != "" {
				h := sha256.Sum256(c.Body())
				expect := "sha-256=:" + base64.StdEncoding.EncodeToString(h[:]) + ":"
				if d != expect {
					return vayu.Err(400, "content digest mismatch")
				}
			}
			return next(c)
		}
	}
}
