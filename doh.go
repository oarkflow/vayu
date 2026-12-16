package vayu

import (
	"encoding/base64"
	"strings"
)

// ---- DNS-over-HTTPS handler (RFC 8484) ----

// DoHHandler mounts /dns-query; resolver receives the wire-format
// query and returns the wire-format response.
func (a *App) DoHHandler(resolver func(query []byte) []byte) Handler {
	return func(c Ctx) error {
		if resolver == nil {
			return Err(500, "dns resolver not configured")
		}
		var q []byte
		switch c.Method() {
		case "GET":
			enc := c.Query("dns")
			if enc == "" {
				return Err(400, "missing dns param")
			}
			decoded, err := base64.RawURLEncoding.DecodeString(enc)
			if err != nil { // tolerate padded encoding too
				decoded, err = base64.URLEncoding.DecodeString(enc)
			}
			if err != nil || len(decoded) == 0 {
				return Err(400, "bad dns param")
			}
			q = decoded
		case "POST":
			if ct := c.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/dns-message") {
				return Err(415, "expected application/dns-message")
			}
			q = c.Body()
			if len(q) == 0 {
				return Err(400, "empty dns query")
			}
		default:
			return Err(405, "method not allowed")
		}
		c.Set("Content-Type", "application/dns-message")
		c.Set("Cache-Control", "no-store")
		return c.SendBytes(resolver(q))
	}
}
