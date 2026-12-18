package httpsignature

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"

	"github.com/oarkflow/vayu"
)

// HTTPSignature verifies RFC 9421-style HMAC Signature header.
func New(secret string) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			sig := c.Get("Signature")
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(c.Method() + " " + c.Path()))
			expect := base64.StdEncoding.EncodeToString(mac.Sum(nil))
			if !hmac.Equal([]byte(sig), []byte(expect)) {
				return vayu.Err(401, "invalid signature")
			}
			return next(c)
		}
	}
}

// SignRequest signs a method + path for HTTPSignature.
func SignRequest(secret, method, path string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(method + " " + path))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
