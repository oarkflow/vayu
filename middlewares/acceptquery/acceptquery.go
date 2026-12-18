package acceptquery

import (
	"strings"

	"github.com/oarkflow/vayu"
)

// AcceptQuery overrides the Accept request header from a query parameter (default "_format").
func New(param ...string) vayu.Middleware {
	key := "_format"
	if len(param) > 0 && param[0] != "" {
		key = param[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			switch strings.ToLower(c.Query(key)) {
			case "json":
				c.SetRequestHeader("Accept", "application/json")
			case "xml":
				c.SetRequestHeader("Accept", "application/xml")
			case "html":
				c.SetRequestHeader("Accept", "text/html")
			case "text", "txt":
				c.SetRequestHeader("Accept", "text/plain")
			}
			return next(c)
		}
	}
}
