package securitytxt

import (
	"time"

	"github.com/oarkflow/vayu"
)

// MountSecurityTxt serves /.well-known/security.txt (RFC 9116).
func MountSecurityTxt(a *vayu.App, contact string) *vayu.App {
	a.Get("/.well-known/security.txt", func(c vayu.Ctx) error {
		return c.SendString("Contact: " + contact + "\nExpires: " +
			time.Now().AddDate(1, 0, 0).Format(time.RFC3339) + "\n")
	})
	return a
}
