package securityutil

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/oarkflow/vayu"
)

type PasswordPolicy struct {
	MinLength     int
	RequireUpper  bool
	RequireLower  bool
	RequireDigit  bool
	RequireSymbol bool
}

func (p PasswordPolicy) Validate(pw string) error {
	if p.MinLength == 0 {
		p.MinLength = 8
	}
	if len(pw) < p.MinLength {
		return fmt.Errorf("password too short (min %d)", p.MinLength)
	}
	var upper, lower, digit, symbol bool
	for _, r := range pw {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	if p.RequireUpper && !upper {
		return fmt.Errorf("password needs uppercase")
	}
	if p.RequireLower && !lower {
		return fmt.Errorf("password needs lowercase")
	}
	if p.RequireDigit && !digit {
		return fmt.Errorf("password needs digit")
	}
	if p.RequireSymbol && !symbol {
		return fmt.Errorf("password needs symbol")
	}
	return nil
}

func SanitizeHTML(s string) string { return html.EscapeString(s) }

func safeLocalPath(userPath string) (string, error) {
	clean := filepath.Clean(strings.TrimLeft(filepath.FromSlash(userPath), string(filepath.Separator)))
	if !filepath.IsLocal(clean) {
		return "", vayu.Err(403, "path traversal blocked")
	}
	return clean, nil
}

func SafePath(base, userPath string) (string, error) {
	clean, err := safeLocalPath(userPath)
	if err != nil {
		return "", err
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	root, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(absBase, clean)
	resolved := joined
	var suffix []string
	for {
		if _, err := os.Lstat(resolved); err == nil {
			resolved, err = filepath.EvalSymlinks(resolved)
			if err != nil {
				return "", err
			}
			break
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(resolved)
		if parent == resolved {
			return "", vayu.Err(403, "path traversal blocked")
		}
		suffix = append(suffix, filepath.Base(resolved))
		resolved = parent
	}
	for i := len(suffix) - 1; i >= 0; i-- {
		resolved = filepath.Join(resolved, suffix[i])
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || (rel != "." && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
		return "", vayu.Err(403, "path traversal blocked")
	}
	return resolved, nil
}

func OpenSafeFile(base, userPath string, flags int, perm os.FileMode) (*os.File, error) {
	local, err := safeLocalPath(userPath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	f, openErr := root.OpenFile(local, flags, perm)
	closeErr := root.Close()
	if openErr != nil {
		return nil, openErr
	}
	if closeErr != nil {
		_ = f.Close()
		return nil, closeErr
	}
	return f, nil
}

func SSRFGuard(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("blocked scheme %s", u.Scheme)
	}
	host := u.Hostname()
	ips, err := net.LookupIP(host)
	if err != nil {
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return err
		}
	}
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("blocked private address %s", ip)
		}
	}
	return nil
}

func UploadGuard(filename string, data []byte, allowedExts []string) error {
	ext := strings.ToLower(filepath.Ext(filename))
	ok := false
	for _, e := range allowedExts {
		if ext == e {
			ok = true
		}
	}
	if !ok {
		return vayu.Err(400, "file type not allowed: "+ext)
	}
	switch ext {
	case ".png":
		if len(data) < 8 || string(data[1:4]) != "PNG" {
			return vayu.Err(400, "invalid PNG")
		}
	case ".jpg", ".jpeg":
		if len(data) < 3 || data[0] != 0xff || data[1] != 0xd8 {
			return vayu.Err(400, "invalid JPEG")
		}
	case ".pdf":
		if len(data) < 4 || string(data[:4]) != "%PDF" {
			return vayu.Err(400, "invalid PDF")
		}
	case ".gif":
		if len(data) < 6 || !strings.HasPrefix(string(data[:6]), "GIF") {
			return vayu.Err(400, "invalid GIF")
		}
	}
	return nil
}
