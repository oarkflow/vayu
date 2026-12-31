package vayu

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- Multipart uploads ----

// UploadedFile is one multipart file part.
type UploadedFile struct {
	Filename string
	Header   map[string][]string
	Size     int64
	data     []byte
}

func (f *UploadedFile) Bytes() []byte { return f.data }
func (f *UploadedFile) Save(path string) error {
	return os.WriteFile(path, f.data, 0644)
}

// FormFile returns the first uploaded file for field name.
func (c *ctx) FormFile(name string) (*UploadedFile, error) {
	files, err := c.FormFiles(name)
	if err != nil || len(files) == 0 {
		return nil, err
	}
	return files[0], nil
}

// FormFiles returns all uploaded files for field name.
func (c *ctx) FormFiles(name string) ([]*UploadedFile, error) {
	ct := c.Get("Content-Type")
	_, params, err := mime.ParseMediaType(ct)
	if err != nil || params["boundary"] == "" {
		return nil, Err(400, "expected multipart/form-data")
	}
	mr := multipart.NewReader(bytes.NewReader(c.body), params["boundary"])
	var out []*UploadedFile
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, Err(400, "multipart parse: "+err.Error())
		}
		data, _ := io.ReadAll(part)
		if part.FormName() == name && part.FileName() != "" {
			out = append(out, &UploadedFile{
				Filename: part.FileName(),
				Header:   part.Header,
				Size:     int64(len(data)),
				data:     data,
			})
		}
	}
	return out, nil
}

// ---- Body parsers registry ----

// BodyParser parses a request body into v.
type BodyParser func(body []byte, v any) error

var bodyParsers = map[string]BodyParser{}

// RegisterBodyParser adds a content-type parser (e.g. application/xml).
func RegisterBodyParser(contentType string, p BodyParser) {
	bodyParsers[contentType] = p
}

// Bind parses body by Content-Type (JSON built-in; register others).
func (c *ctx) Bind(v any) error {
	ct := c.Get("Content-Type")
	if i := strings.Index(ct, ";"); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if p, ok := bodyParsers[ct]; ok {
		return p(c.body, v)
	}
	switch ct {
	case "application/json", "":
		return c.BindJSON(v)
	case "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(c.body))
		if err != nil {
			return err
		}
		return bindValues(vals, v)
	case "text/plain":
		if sp, ok := v.(*string); ok {
			*sp = string(c.body)
			return nil
		}
		return Err(415, "text/plain binds to *string")
	}
	return Err(415, "unsupported content type: "+ct)
}

// ---- Binding + validation ----

func bindValues(vals url.Values, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.Elem().Kind() != reflect.Struct {
		return errors.New("vayu: bind target must be *struct")
	}
	sv := rv.Elem()
	t := sv.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := f.Tag.Get("form")
		if name == "" {
			name = f.Tag.Get("json")
			if j := strings.Index(name, ","); j >= 0 {
				name = name[:j]
			}
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		raw := vals.Get(name)
		if raw == "" {
			continue
		}
		setField(sv.Field(i), raw)
	}
	return Validate(v)
}

func setField(fv reflect.Value, raw string) {
	if !fv.CanSet() {
		return
	}
	switch fv.Kind() {
	case reflect.String:
		fv.SetString(raw)
	case reflect.Int, reflect.Int64, reflect.Int32:
		n, _ := strconv.ParseInt(raw, 10, 64)
		fv.SetInt(n)
	case reflect.Float64, reflect.Float32:
		f, _ := strconv.ParseFloat(raw, 64)
		fv.SetFloat(f)
	case reflect.Bool:
		b, _ := strconv.ParseBool(raw)
		fv.SetBool(b)
	}
}

// BindQuery binds query params into struct + validates.
func (c *ctx) BindQuery(v any) error {
	c.parseQuery()
	return bindValues(c.query, v)
}

// BindHeaders binds headers into struct (header tag or field name).
func (c *ctx) BindHeaders(v any) error {
	vals := url.Values{}
	for k, vs := range c.Headers() {
		vals[k] = vs
	}
	return bindValues(vals, v)
}

// ValidationError is one field validation failure.
type ValidationError struct {
	Field string `json:"field"`
	Rule  string `json:"rule"`
}

func (e *ValidationError) Error() string { return e.Field + ": " + e.Rule }

// Validate checks `validate` struct tags (fh-like rule set).
// Rules: required, email, min, max, len, oneof, gte, gt, lte, lt,
// url, uri, uuid, alpha, alphanum, numeric, ip, ipv4, ipv6, cidr,
// datetime[=layout], eqfield, nefield, gtfield, ltfield,
// required_if=Field value, required_with, required_without,
// startswith, endswith, contains, boolean, hexcolor, hostname,
// semver, base64, json, ascii, printascii, multibyte, isdefault,
// omitempty, dive (skipped marker). Unknown rule is an error.
func Validate(v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return nil
	}
	t := rv.Type()
	var errs []string
	fieldVal := func(name string) (reflect.Value, bool) {
		f := rv.FieldByName(name)
		return f, f.IsValid()
	}
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("validate")
		if tag == "" || tag == "-" {
			continue
		}
		fv := rv.Field(i)
		name := t.Field(i).Name
		rules := splitValidateRules(tag)
		skipEmpty := false
		for _, r := range rules {
			if r == "omitempty" {
				skipEmpty = true
			}
		}
		if skipEmpty && fv.IsZero() {
			continue
		}
		for _, rule := range rules {
			rule = strings.TrimSpace(rule)
			if rule == "" || rule == "omitempty" || rule == "dive" {
				continue
			}
			key, arg, _ := strings.Cut(rule, "=")
			sval := ""
			if fv.Kind() == reflect.String {
				sval = fv.String()
			}
			num := numVal(fv)
			length := float64(0)
			switch fv.Kind() {
			case reflect.String, reflect.Slice, reflect.Array, reflect.Map:
				length = float64(fv.Len())
			default:
				length = num
			}
			fail := func() { errs = append(errs, name+": "+key) }
			// empty optional fields skip format rules
			formatRule := map[string]bool{"email": true, "url": true, "uri": true, "uuid": true, "alpha": true, "alphanum": true, "numeric": true, "ip": true, "ipv4": true, "ipv6": true, "cidr": true, "datetime": true, "hostname": true, "hexcolor": true, "semver": true, "base64": true, "json": true}
			if formatRule[key] && fv.Kind() == reflect.String && sval == "" {
				continue
			}
			switch key {
			case "required":
				if fv.IsZero() {
					fail()
				}
			case "isdefault":
				if !fv.IsZero() {
					fail()
				}
			case "email":
				if !strings.Contains(sval, "@") || !strings.Contains(sval[strings.Index(sval, "@"):], ".") {
					fail()
				}
			case "min":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length < n {
					fail()
				}
			case "max":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length > n {
					fail()
				}
			case "len":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length != n {
					fail()
				}
			case "gte":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length < n {
					fail()
				}
			case "gt":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length <= n {
					fail()
				}
			case "lte":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length > n {
					fail()
				}
			case "lt":
				n, err := strconv.ParseFloat(arg, 64)
				if err != nil || length >= n {
					fail()
				}
			case "oneof":
				ok := false
				for _, o := range strings.Split(arg, "|") {
					if fmt.Sprint(fv.Interface()) == o {
						ok = true
					}
				}
				if !ok {
					fail()
				}
			case "url", "uri":
				u, err := url.Parse(sval)
				if err != nil || u.Scheme == "" || (key == "url" && u.Host == "") {
					fail()
				}
			case "uuid":
				if !validUUID(sval) {
					fail()
				}
			case "alpha":
				if sval == "" || strings.IndexFunc(sval, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') }) >= 0 {
					fail()
				}
			case "alphanum":
				if sval == "" || strings.IndexFunc(sval, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') }) >= 0 {
					fail()
				}
			case "numeric":
				if _, err := strconv.ParseFloat(sval, 64); err != nil {
					fail()
				}
			case "ip":
				if net.ParseIP(sval) == nil {
					fail()
				}
			case "ipv4":
				ip := net.ParseIP(sval)
				if ip == nil || ip.To4() == nil {
					fail()
				}
			case "ipv6":
				ip := net.ParseIP(sval)
				if ip == nil || ip.To4() != nil {
					fail()
				}
			case "cidr":
				if _, _, err := net.ParseCIDR(sval); err != nil {
					fail()
				}
			case "datetime":
				layout := arg
				if layout == "" {
					layout = time.RFC3339
				}
				if _, err := time.Parse(layout, sval); err != nil {
					fail()
				}
			case "eqfield", "nefield", "gtfield", "ltfield", "gtefield", "ltefield":
				other, ok := fieldVal(arg)
				if !ok {
					errs = append(errs, name+": unknown field "+arg)
					break
				}
				ov := numVal(other)
				if fv.Kind() == reflect.String && other.Kind() == reflect.String {
					eq := sval == other.String()
					if (key == "eqfield" && !eq) || (key == "nefield" && eq) {
						fail()
					}
					break
				}
				switch key {
				case "eqfield":
					if num != ov {
						fail()
					}
				case "nefield":
					if num == ov {
						fail()
					}
				case "gtfield":
					if num <= ov {
						fail()
					}
				case "ltfield":
					if num >= ov {
						fail()
					}
				case "gtefield":
					if num < ov {
						fail()
					}
				case "ltefield":
					if num > ov {
						fail()
					}
				}
			case "required_if":
				parts := strings.Fields(arg)
				if len(parts) >= 2 {
					if other, ok := fieldVal(parts[0]); ok && fmt.Sprint(other.Interface()) == parts[1] && fv.IsZero() {
						fail()
					}
				} else {
					errs = append(errs, name+": required_if needs Field value")
				}
			case "required_with":
				if other, ok := fieldVal(arg); ok && !other.IsZero() && fv.IsZero() {
					fail()
				}
			case "required_without":
				if other, ok := fieldVal(arg); ok && other.IsZero() && fv.IsZero() {
					fail()
				}
			case "startswith":
				if !strings.HasPrefix(sval, arg) {
					fail()
				}
			case "endswith":
				if !strings.HasSuffix(sval, arg) {
					fail()
				}
			case "contains":
				if !strings.Contains(sval, arg) {
					fail()
				}
			case "excludes":
				if strings.Contains(sval, arg) {
					fail()
				}
			case "boolean":
				if fv.Kind() != reflect.Bool && sval != "true" && sval != "false" {
					fail()
				}
			case "hexcolor":
				if len(sval) < 4 || sval[0] != '#' {
					fail()
				} else if _, err := strconv.ParseUint(sval[1:], 16, 64); err != nil {
					fail()
				}
			case "hostname":
				if sval == "" || strings.ContainsAny(sval, " _/") || !strings.Contains(sval, ".") {
					fail()
				}
			case "semver":
				p := strings.Split(strings.TrimPrefix(sval, "v"), ".")
				if len(p) != 3 {
					fail()
				} else {
					for _, x := range p {
						if _, err := strconv.Atoi(x); err != nil {
							fail()
							break
						}
					}
				}
			case "base64":
				if _, err := base64.StdEncoding.DecodeString(sval); err != nil {
					fail()
				}
			case "json":
				var js any
				if err := stdjson.Unmarshal([]byte(sval), &js); err != nil {
					fail()
				}
			case "ascii":
				for _, r := range sval {
					if r > 127 {
						fail()
						break
					}
				}
			case "printascii":
				for _, r := range sval {
					if r < 32 || r > 126 {
						fail()
						break
					}
				}
			case "multibyte":
				if len(sval) == len([]rune(sval)) {
					fail()
				}
			default:
				errs = append(errs, name+": unknown validation rule "+key)
			}
		}
	}
	if len(errs) > 0 {
		return Err(422, "validation failed: "+strings.Join(errs, "; "))
	}
	return nil
}

func splitValidateRules(tag string) []string {
	// datetime layout may contain commas; keep simple split except
	// re-join fragments that look like layout continuations is out
	// of scope: use RFC3339 or comma-free layouts.
	return strings.Split(tag, ",")
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, ch := range s {
		switch i {
		case 8, 13, 18, 23:
			if ch != '-' {
				return false
			}
		default:
			if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
				return false
			}
		}
	}
	return true
}

func numVal(fv reflect.Value) float64 {
	switch fv.Kind() {
	case reflect.Int, reflect.Int64, reflect.Int32:
		return float64(fv.Int())
	case reflect.Float64, reflect.Float32:
		return fv.Float()
	case reflect.String:
		return float64(len(fv.String()))
	}
	return 0
}

// ---- Cookies / signed cookies / sessions ----

// CookieOptions for SetCookieOpts.
type CookieOptions struct {
	MaxAge   int
	Path     string
	Domain   string
	Secure   bool
	HTTPOnly bool
	SameSite string // Lax | Strict | None
	// Insecure explicitly opts out of the automatic Secure flag that
	// is otherwise forced on TLS requests, under Config.Hardened, and
	// for SameSite=None. Local plain-HTTP development only.
	Insecure bool
}

func (c *ctx) SetCookieOpts(name, value string, o CookieOptions) {
	// Secure by default where it matters: a cookie set over TLS, in a
	// Hardened app, or with SameSite=None (browsers require Secure
	// there) gets the Secure flag unless Insecure opts out explicitly.
	hardenedCookies := c.app != nil && c.app.cfg.Hardened && !c.app.cfg.InsecureCookies
	if !o.Insecure && (o.Secure || c.tlsState != nil || hardenedCookies ||
		strings.EqualFold(o.SameSite, "None")) {
		o.Secure = true
	}
	if !validHeaderName(name) || !validHeaderValue(o.Path) || !validHeaderValue(o.Domain) || !validHeaderValue(o.SameSite) {
		return
	}
	var b strings.Builder
	b.WriteString(name + "=" + url.QueryEscape(value))
	if o.MaxAge != 0 {
		fmt.Fprintf(&b, "; Max-Age=%d", o.MaxAge)
	}
	path := o.Path
	if path == "" {
		path = "/"
	}
	b.WriteString("; Path=" + path)
	if o.Domain != "" {
		b.WriteString("; Domain=" + o.Domain)
	}
	if o.Secure {
		b.WriteString("; Secure")
	}
	if o.HTTPOnly {
		b.WriteString("; HttpOnly")
	}
	if o.SameSite != "" {
		b.WriteString("; SameSite=" + o.SameSite)
	}
	c.Append("Set-Cookie", b.String())
}

func signValue(secret, value string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(value))
	return value + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SetSignedCookie sets an HMAC-signed cookie.
func (c *ctx) SetSignedCookie(name, value, secret string, o CookieOptions) {
	c.SetCookieOpts(name, signValue(secret, value), o)
}

// SignedCookie verifies and returns a signed cookie value.
func (c *ctx) SignedCookie(name, secret string) (string, bool) {
	raw := c.Cookie(name)
	i := strings.LastIndex(raw, ".")
	if i < 0 {
		return "", false
	}
	value, sig := raw[:i], raw[i+1:]
	expect := signValue(secret, value)
	expectSig := expect[strings.LastIndex(expect, ".")+1:]
	if !hmac.Equal([]byte(sig), []byte(expectSig)) {
		return "", false
	}
	return value, true
}

// Session store (in-memory default; replace via SessionStore interface).
type SessionStore interface {
	Get(id string) (map[string]any, bool)
	Set(id string, data map[string]any)
	Delete(id string)
}

type memorySessions struct {
	mu sync.Mutex
	m  map[string]map[string]any
}

func (s *memorySessions) Get(id string) (map[string]any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
	return v, ok
}

const maxMemorySessions = 100000

func (s *memorySessions) Set(id string, data map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.m[id]; !exists && len(s.m) >= maxMemorySessions {
		for k := range s.m { // evict arbitrary entry; bounded state
			delete(s.m, k)
			break
		}
	}
	s.m[id] = data
}
func (s *memorySessions) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

var defaultSessions = &memorySessions{m: map[string]map[string]any{}}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Session returns the session map, creating + setting cookie if needed.
// Deprecated: prefer Sessions middleware. Under Hardened the cookie is
// signed with Config.AuthSecret and Secure/__Host-; without a secret
// under Hardened no persistent (unsigned) session is issued.
func (c *ctx) Session() map[string]any {
	store := c.app.sessionStore
	if store == nil {
		store = defaultSessions
	}
	hardened := c.app != nil && c.app.cfg.Hardened
	secret := ""
	if c.app != nil {
		secret = c.app.cfg.AuthSecret
	}
	if hardened && secret == "" {
		return map[string]any{} // ephemeral; unsigned session refused
	}
	cfg := SessionConfig{CookieName: "vayu_session", Secret: secret}
	name, secure := secureSessionCookie(cfg, hardened, c)
	id := ""
	if secret != "" {
		if v, ok := c.SignedCookie(name, secret); ok {
			id = v
		}
	} else {
		id = c.Cookie(name)
	}
	if id != "" {
		if data, ok := store.Get(id); ok {
			return data
		}
	}
	id = randomToken()
	data := map[string]any{}
	store.Set(id, data)
	opts := CookieOptions{HTTPOnly: true, Secure: secure, SameSite: "Lax", MaxAge: 86400 * 7}
	if secret != "" {
		c.SetSignedCookie(name, id, secret, opts)
	} else {
		c.SetCookieOpts(name, id, opts)
	}
	return data
}

// SetSessionStore replaces the session backend (Redis etc. via plugin).
func (a *App) SetSessionStore(s SessionStore) { a.sessionStore = s }

// ---- Negotiation / ETag / Range / Stream / Proxy / IP ----

// Negotiate picks the best offered content type from Accept.
func (c *ctx) Negotiate(offers ...string) string {
	accept := c.Get("Accept")
	if accept == "" || strings.Contains(accept, "*/*") {
		return offers[0]
	}
	for _, o := range offers {
		if strings.Contains(accept, o) {
			return o
		}
	}
	return offers[0]
}

// ETag sets ETag from body hash; returns true if 304 was sent.
func (c *ctx) CheckETag() bool {
	c.materializeBody()
	sum := sha256.Sum256(c.respBody)
	tag := `"` + hex.EncodeToString(sum[:8]) + `"`
	c.Set("ETag", tag)
	if c.Get("If-None-Match") == tag {
		c.status = 304
		c.respBody = nil
		c.bodyStr = ""
		return true
	}
	return false
}

// Stream sends a streaming response from reader incrementally
// (chunked, backpressured, never whole-buffered; Range requests
// fall back to buffered seek).
func (c *ctx) Stream(contentType string, r io.Reader) error {
	c.contentType = contentType
	if c.Get("Range") == "" && c.flushFn != nil {
		buf := make([]byte, 32*1024)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if werr := c.WriteStream(buf[:n]); werr != nil {
					return werr
				}
			}
			if err == io.EOF {
				return c.EndStream()
			}
			if err != nil {
				return err
			}
		}
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	// Range support
	if rng := c.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		var start, end int64 = 0, int64(len(data)) - 1
		parts := strings.SplitN(rng[6:], "-", 2)
		if parts[0] != "" {
			start, _ = strconv.ParseInt(parts[0], 10, 64)
		}
		if len(parts) > 1 && parts[1] != "" {
			end, _ = strconv.ParseInt(parts[1], 10, 64)
		}
		if start < 0 || start >= int64(len(data)) || end < start {
			return Err(416, "range not satisfiable")
		}
		if end >= int64(len(data)) {
			end = int64(len(data)) - 1
		}
		c.status = 206
		c.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		c.respBody = data[start : end+1]
		return nil
	}
	c.respBody = data
	return nil
}

// Proxy forwards the request to target base URL (reverse proxy).
// Authorization/Cookie are stripped by default (untrusted upstream);
// use ProxyWithOptions with ForwardCredentials for a trusted one.
// The upstream is operator-configured, so private targets are
// allowed unless Options.Egress restricts them.
func Proxy(target string) Handler { return ProxyWithOptions(target, ProxyOptions{}) }

// ProxyOptions configures ProxyWithOptions.
type ProxyOptions struct {
	ForwardCredentials bool
	Egress             *EgressPolicy
	Timeout            time.Duration
}

func ProxyWithOptions(target string, opts ProxyOptions) Handler {
	policy := EgressPolicy{AllowPrivate: true, MaxRedirects: -1}
	if opts.Egress != nil {
		policy = *opts.Egress
	}
	client := policy.HTTPClient()
	if opts.Timeout > 0 {
		client.Timeout = opts.Timeout
	} else {
		client.Timeout = 30 * time.Second
	}
	return func(c Ctx) error {
		cc := c.(*ctx)
		url := strings.TrimSuffix(target, "/") + cc.path
		if cc.rawQuery != "" {
			url += "?" + cc.rawQuery
		}
		req, err := http.NewRequest(cc.method, url, bytes.NewReader(cc.body))
		if err != nil {
			return Err(502, "proxy: "+err.Error())
		}
		for k, vs := range cc.Headers() {
			if !opts.ForwardCredentials && (strings.EqualFold(k, "Authorization") ||
				strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Proxy-Authorization")) {
				continue
			}
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return Err(502, "proxy: "+err.Error())
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		for k, vs := range resp.Header {
			for _, v := range vs {
				cc.Append(k, v)
			}
		}
		cc.status = resp.StatusCode
		cc.respBody = data
		return nil
	}
}

// IP returns client IP honoring trusted proxies: peer must be in
// trusted list (IP or CIDR), then walk XFF from right skipping trusted.
func (c *ctx) IP(trustedProxies ...string) string {
	if len(trustedProxies) == 0 || !ipTrusted(c.remoteIP, trustedProxies) {
		return c.remoteIP
	}
	xff := c.Get("X-Forwarded-For")
	if xff == "" {
		return c.remoteIP
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if ip == "" || ipTrusted(ip, trustedProxies) {
			continue
		}
		return ip
	}
	return strings.TrimSpace(parts[0])
}

func ipTrusted(ip string, trusted []string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	for _, t := range trusted {
		t = strings.TrimSpace(t)
		if strings.Contains(t, "/") {
			if _, network, err := net.ParseCIDR(t); err == nil && network.Contains(parsed) {
				return true
			}
		} else if tp := net.ParseIP(t); tp != nil && tp.Equal(parsed) {
			return true
		}
	}
	return false
}

// Idempotency middleware: replays stored response for Idempotency-Key.
// Header, exempt methods, replay header, key fn, Skip/Enabled/ErrorHandler
// configurable via options (or IdempotencyWithConfig).
func Idempotency(opts ...IdempotencyOption) Middleware {
	cfg := IdempotencyConfig{Header: "Idempotency-Key", ExemptMethods: []string{"GET"}}
	for _, o := range opts {
		o(&cfg)
	}
	return IdempotencyWithConfig(cfg)
}

// IdempotencyWithConfig is the config-struct form.
func IdempotencyWithConfig(cfg IdempotencyConfig, opts ...IdempotencyOption) Middleware {
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.Header == "" {
		cfg.Header = "Idempotency-Key"
	}
	if len(cfg.ExemptMethods) == 0 {
		cfg.ExemptMethods = []string{"GET"}
	}
	var mu sync.Mutex
	store := map[string][]byte{}
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if cfg.skipped(c) {
				return next(c)
			}
			key := c.Get(cfg.Header)
			if cfg.KeyFn != nil {
				key = cfg.KeyFn(c)
			}
			exempt := false
			for _, m := range cfg.ExemptMethods {
				if c.Method() == m {
					exempt = true
				}
			}
			if key == "" || exempt {
				return next(c)
			}
			mu.Lock()
			if prev, ok := store[key]; ok {
				mu.Unlock()
				if cfg.ReplayHeader != "" && cfg.ReplayHeader != "-" {
					c.Set(cfg.ReplayHeader, "true")
				}
				return c.JSONString(string(prev))
			}
			mu.Unlock()
			if err := next(c); err != nil {
				return cfg.fail(c, err)
			}
			mu.Lock()
			store[key] = append([]byte{}, c.ResponseBody()...)
			mu.Unlock()
			return nil
		}
	}
}

var _ = net.IPv4len
