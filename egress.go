package vayu

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Kavach egress plane (v7.3.0): the single outbound path for
// user-influenced URLs. Resolve once, validate EVERY resolved IP,
// then dial the pinned IP — DNS is never re-resolved between check
// and dial, so rebinding cannot swap a public answer for a private
// one. TLS SNI / certificate name and the Host header still use the
// original hostname (net/http derives them from the URL, not the
// dial address). Redirects are revalidated hop by hop.
//
// Zero EgressPolicy is default-deny: private/loopback/link-local/
// metadata targets are refused, redirects capped at 5, response
// capped at 32 MiB. AllowPrivate is the explicit opt-in for trusted
// internal destinations.

var ErrEgressDenied = errors.New("vayu: egress denied by policy")

// EgressResolver resolves a hostname to IPs. Hook for tests and for
// deployments with a validating resolver. It is called exactly once
// per connection; the returned IPs are validated and pinned.
type EgressResolver func(ctx context.Context, host string) ([]net.IP, error)

// EgressPolicy governs one class of outbound requests. Every field
// is configurable; zero value is the safe default described above.
type EgressPolicy struct {
	// AllowedHosts, when non-empty, is an allowlist of hostnames
	// (exact, "*.example.com" suffix, optionally "host:port").
	// Applies to the initial URL and every redirect target.
	AllowedHosts []string
	// AllowPrivate explicitly permits loopback/private/link-local/
	// metadata IPs. Only for destinations the operator configured,
	// never for user-supplied URLs.
	AllowPrivate bool
	// MaxBytes caps the response body. 0 = 32 MiB, negative = unlimited.
	MaxBytes int64
	// Timeout bounds the whole fetch (including redirects). 0 = 30s.
	Timeout time.Duration
	// MaxRedirects: 0 = 5, negative = do not follow (return 3xx as-is).
	MaxRedirects int
	// Resolver overrides DNS resolution (tests, split-horizon).
	Resolver EgressResolver
	// SensitiveHeaders are extra header names stripped when a
	// redirect (or pagination step) changes origin, on top of the
	// built-in Authorization/Cookie/API-key set.
	SensitiveHeaders []string
	// TLSConfig is cloned per connection; empty ServerName is filled
	// from the URL hostname, preserving SNI under IP pinning.
	TLSConfig *tls.Config
	// DialContext, when set, performs the actual TCP dial to the
	// already-validated pinned "IP:port" address (tests, proxies
	// that dial on our behalf). It must dial that address, not
	// re-resolve the hostname.
	DialContext func(ctx context.Context, network, pinnedAddr string) (net.Conn, error)
	// Sink, when set, receives an "egress.deny" SecurityEvent for
	// every refusal. Sink errors are ignored (the deny stands).
	Sink SecurityEventSink
}

func (p EgressPolicy) maxBytes() int64 {
	if p.MaxBytes == 0 {
		return 32 << 20
	}
	return p.MaxBytes
}

func (p EgressPolicy) maxRedirects() int {
	if p.MaxRedirects == 0 {
		return 5
	}
	return p.MaxRedirects
}

func (p EgressPolicy) deny(host, reason string) error {
	if p.Sink != nil {
		_ = p.Sink.AppendSecurityEvent(SecurityEvent{
			Time: time.Now(), Kind: "egress.deny", Subject: host,
			Detail: map[string]string{"reason": reason},
		})
	}
	return fmt.Errorf("%w: %s (%s)", ErrEgressDenied, reason, host)
}

var metadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"), // cloud metadata (link-local)
	net.ParseIP("fd00:ec2::254"),   // cloud metadata IPv6
	net.ParseIP("100.100.100.200"), // Alibaba metadata (CGNAT range)
}

func isMetadataIP(ip net.IP) bool {
	for _, m := range metadataIPs {
		if m.Equal(ip) {
			return true
		}
	}
	return false
}

// egressIPAllowed reports whether ip may be dialed under p. Every
// resolved IP must pass; a single private answer poisons the name
// (mixed answers are the classic rebinding shape).
func (p EgressPolicy) ipAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if p.AllowPrivate {
		return true
	}
	if isMetadataIP(ip) {
		return false
	}
	return publicOutboundIP(ip)
}

func isLocalHostname(host string) bool {
	l := strings.ToLower(strings.TrimSuffix(host, "."))
	return l == "localhost" || strings.HasSuffix(l, ".localhost") ||
		strings.HasSuffix(l, ".local") || strings.HasSuffix(l, ".internal")
}

// hostAllowed checks AllowedHosts (exact / *.suffix / host:port).
func (p EgressPolicy) hostAllowed(hostport string) bool {
	if len(p.AllowedHosts) == 0 {
		return true
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pat := range p.AllowedHosts {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		if strings.Contains(pat, ":") && !strings.HasPrefix(pat, "*.") {
			// host:port pattern must match the full authority.
			if strings.EqualFold(pat, hostport) {
				return true
			}
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			if strings.HasSuffix(host, pat[1:]) && host != pat[2:] {
				return true
			}
			continue
		}
		if host == pat {
			return true
		}
	}
	return false
}

// ValidateEgressURL checks scheme/host/allowlist without resolving.
// IP validation happens at dial time on the pinned addresses.
func (p EgressPolicy) ValidateEgressURL(u *url.URL) error {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return p.deny("", "URL must be http(s) with a host")
	}
	if u.User != nil {
		return p.deny(u.Host, "userinfo in URL is not allowed")
	}
	if !p.hostAllowed(u.Host) {
		return p.deny(u.Host, "host not in egress allowlist")
	}
	if !p.AllowPrivate && isLocalHostname(u.Hostname()) {
		return p.deny(u.Host, "local hostname blocked")
	}
	return nil
}

func (p EgressPolicy) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if strings.Contains(host, "%") {
		return nil, p.deny(host, "scoped IP literals are not allowed")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// DialContextFor returns a dialer that resolves once, validates
// every IP, and dials a pinned IP. This is the TOCTOU fix shared by
// Fetch, the general Client, and the raw HTTP transport.
func (p EgressPolicy) DialContextFor(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	base := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if !p.hostAllowed(addr) {
			return nil, p.deny(addr, "host not in egress allowlist")
		}
		if !p.AllowPrivate && isLocalHostname(host) {
			return nil, p.deny(host, "local hostname blocked")
		}
		ips, err := p.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, p.deny(host, "host resolved to no addresses")
		}
		for _, ip := range ips {
			if !p.ipAllowed(ip) {
				return nil, p.deny(host, "host resolves to non-public IP "+ip.String())
			}
		}
		var lastErr error
		for _, ip := range ips {
			pinned := net.JoinHostPort(ip.String(), port)
			var conn net.Conn
			if p.DialContext != nil {
				conn, err = p.DialContext(ctx, network, pinned)
			} else {
				conn, err = base.DialContext(ctx, network, pinned)
			}
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		return nil, lastErr
	}
}

var sensitiveHeaderNames = map[string]bool{
	"authorization": true, "cookie": true, "proxy-authorization": true,
	"x-api-key": true, "api-key": true, "x-auth-token": true,
	"x-amz-security-token": true, "x-goog-api-key": true,
}

func (p EgressPolicy) isSensitiveHeader(name string) bool {
	if sensitiveHeaderNames[strings.ToLower(name)] {
		return true
	}
	for _, h := range p.SensitiveHeaders {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return false
}

// OriginOf returns scheme://host[:port] with default ports removed.
func OriginOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return originOfURL(u)
}

func originOfURL(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if (u.Scheme == "https" && strings.HasSuffix(host, ":443")) ||
		(u.Scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	return strings.ToLower(u.Scheme) + "://" + host
}

// SameOrigin reports whether two URLs share scheme+host+port.
func SameOrigin(a, b string) bool {
	oa, ob := OriginOf(a), OriginOf(b)
	return oa != "" && oa == ob
}

// StripCredentialsForOrigin returns a copy of headers with credential
// headers removed when toURL is a different origin than fromURL.
// Pagination/next-link followers must call this per hop: a next URL
// is server-controlled and must not inherit the first origin's
// Authorization/Cookie/API keys.
func StripCredentialsForOrigin(headers map[string]string, fromURL, toURL string) map[string]string {
	return EgressPolicy{}.stripForOrigin(headers, fromURL, toURL)
}

func (p EgressPolicy) stripForOrigin(headers map[string]string, fromURL, toURL string) map[string]string {
	out := make(map[string]string, len(headers))
	same := SameOrigin(fromURL, toURL)
	for k, v := range headers {
		if !same && p.isSensitiveHeader(k) {
			continue
		}
		out[k] = v
	}
	return out
}

// checkRedirect is the shared redirect guard: cap, no https->http
// downgrade, allowlist/local-name revalidation (IP revalidation
// happens in the pinned dialer), credential strip on origin change.
func (p EgressPolicy) checkRedirect(req *http.Request, via []*http.Request) error {
	max := p.maxRedirects()
	if max < 0 || len(via) > max {
		return http.ErrUseLastResponse
	}
	if err := p.ValidateEgressURL(req.URL); err != nil {
		return err
	}
	if len(via) > 0 {
		prev := via[len(via)-1].URL
		if prev.Scheme == "https" && req.URL.Scheme != "https" {
			return p.deny(req.URL.Host, "https-to-http redirect downgrade refused")
		}
		if originOfURL(prev) != originOfURL(req.URL) {
			for name := range req.Header {
				if p.isSensitiveHeader(name) {
					req.Header.Del(name)
				}
			}
		}
	}
	return nil
}

// HTTPClient builds an http.Client whose transport dials only
// validated pinned IPs under p. Proxy is disabled: a proxy would
// re-resolve and defeat pinning.
func (p EgressPolicy) HTTPClient() *http.Client {
	tlsCfg := p.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg = tlsCfg.Clone()
	}
	tr := &http.Transport{
		Proxy:               nil,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		DialContext:         p.DialContextFor(10 * time.Second),
	}
	return &http.Client{Transport: tr, CheckRedirect: p.checkRedirect}
}

// Fetch performs one egress request under policy: pinned-IP dial,
// redirect revalidation, credential strip on origin change, and a
// response size cap. This is the contract entry point
// (FetchReq/FetchResp in kavach_contract.go).
func Fetch(ctx context.Context, policy EgressPolicy, req FetchReq) (FetchResp, error) {
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = "GET"
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return FetchResp{}, err
	}
	if err := policy.ValidateEgressURL(u); err != nil {
		return FetchResp{}, err
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = policy.Timeout
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var rdr io.Reader
	if req.Body != nil {
		rdr = bytes.NewReader(req.Body)
	}
	hreq, err := http.NewRequestWithContext(ctx, method, req.URL, rdr)
	if err != nil {
		return FetchResp{}, err
	}
	for k, v := range req.Headers {
		hreq.Header.Set(k, v)
	}
	hc := policy.HTTPClient()
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(hreq)
	if err != nil {
		return FetchResp{}, err
	}
	defer resp.Body.Close()
	max := policy.maxBytes()
	var body []byte
	if max > 0 {
		body, err = io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err == nil && int64(len(body)) > max {
			return FetchResp{}, fmt.Errorf("vayu: egress response exceeds %d bytes", max)
		}
	} else {
		body, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		return FetchResp{}, err
	}
	return FetchResp{Status: resp.StatusCode, Headers: resp.Header.Clone(), Body: body}, nil
}

// policyForConfiguredURL derives a policy for an operator-configured
// destination (AI provider, ACME directory, OTLP collector): the
// credential/destination is bound to that one host, private targets
// are allowed only when the operator literally configured a
// private/loopback host (local model/collector), and redirects to
// any other host are refused so credentials cannot leak sideways.
func policyForConfiguredURL(rawURL string) EgressPolicy {
	p := EgressPolicy{}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return p
	}
	p.AllowedHosts = []string{u.Host}
	host := u.Hostname()
	if isLocalHostname(host) {
		p.AllowPrivate = true
	} else if ip := net.ParseIP(host); ip != nil && !publicOutboundIP(ip) && !isMetadataIP(ip) {
		p.AllowPrivate = true
	}
	return p
}

// TunnelWithPolicy is Ctx.Tunnel under an egress policy: the CONNECT
// target is dialed only if it resolves to validated pinned IPs
// (zero policy denies private/metadata). Prefer this over Tunnel
// whenever the target is client-influenced.
func (c *ctx) TunnelWithPolicy(addr string, policy EgressPolicy) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Err(400, "tunnel target must be host:port")
	}
	if !policy.AllowPrivate && isLocalHostname(host) {
		return Err(403, "tunnel target blocked by egress policy")
	}
	upstream, err := policy.DialContextFor(10*time.Second)(c.Context(), "tcp", addr)
	if err != nil {
		return Err(502, "tunnel dial failed: "+err.Error())
	}
	defer upstream.Close()
	if c.conn == nil {
		return Err(501, "tunnel not supported on this transport")
	}
	if _, err := io.WriteString(c.conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return err
	}
	c.streaming = true
	c.written = true
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, c.conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c.conn, upstream); done <- struct{}{} }()
	<-done
	return nil
}
