package vayu

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---- Robust outbound HTTP client ----
//
// Parallel requests, per-host circuit breaker with half-open probe,
// retries with jitter + Retry-After, bulkhead concurrency limit with
// bounded queue wait, connection pooling, SSRF guard (literal IP,
// resolved DNS and redirect targets), load balancing with failover,
// hedging, metrics. Every parameter is configurable via ClientConfig
// or functional options; exported fields remain for compatibility and
// are honored dynamically (transport fields apply at construction).
//
// Safety defaults: retries and hedging only run for idempotent
// methods (GET/HEAD/OPTIONS/TRACE/PUT/DELETE/QUERY) or when the
// request carries an IdempotencyKey, so a POST is never silently
// duplicated. Set RetryNonIdempotent to override.
//
//	cl := vayu.NewClient(
//	    vayu.ClientMaxConcurrent(100),
//	    vayu.ClientCBThreshold(5),
//	    vayu.ClientRetries(3),
//	)
//	results := cl.DoAll(ctx, []vayu.ClientRequest{{Method: "GET", URL: u1}})
type Client struct {
	HTTP          *http.Client
	Retries       int
	BaseDelay     time.Duration
	MaxDelay      time.Duration // backoff cap (0 = 10s)
	AllowPrivate  bool
	Headers       map[string]string
	UserAgent     string
	MaxConcurrent int           // bulkhead (0 = 256)
	QueueTimeout  time.Duration // max bulkhead wait (0 = wait for ctx)
	Timeout       time.Duration // per attempt
	// Circuit breaker per host
	CBThreshold int           // consecutive failures to open (0 = 5)
	CBCooldown  time.Duration // open duration (0 = 30s)
	HedgeAfter  time.Duration // >0: hedged request after delay (idempotent only)

	MaxResponseBytes   int64 // 0 = 32 MiB, negative = unlimited
	MaxRedirects       int   // 0 = 10, negative = do not follow
	RetryNonIdempotent bool
	RetryStatuses      []int // nil = 408,425,429,500,502,503,504
	// Egress, when set, is the Kavach egress policy for every dial
	// (allowlist/resolver/sensitive headers). AllowPrivate on the
	// client still applies unless the policy sets it. Nil = policy
	// derived from AllowPrivate (deny-private default, pinned IPs).
	Egress *EgressPolicy

	breakers sync.Map // host -> *breaker
	rr       atomic.Uint64
	Stats    ClientStats

	semMu    sync.Mutex
	semInUse int
	semWait  []chan struct{}
	dnsCache sync.Map // host -> dnsEntry
}

type ClientStats struct {
	Requests         atomic.Int64
	Successes        atomic.Int64
	Errors           atomic.Int64
	Retries          atomic.Int64
	Hedged           atomic.Int64
	CBOpen           atomic.Int64
	CBRejected       atomic.Int64
	BulkheadRejected atomic.Int64
	Failovers        atomic.Int64
}

// ClientConfig mirrors every Client parameter. Zero values take the
// documented defaults unless noted.
type ClientConfig struct {
	Retries            int
	BaseDelay          time.Duration
	MaxDelay           time.Duration
	AllowPrivate       bool
	Headers            map[string]string
	UserAgent          string
	MaxConcurrent      int
	QueueTimeout       time.Duration
	Timeout            time.Duration
	CBThreshold        int
	CBCooldown         time.Duration
	HedgeAfter         time.Duration
	MaxResponseBytes   int64
	MaxRedirects       int
	RetryNonIdempotent bool
	RetryStatuses      []int
	Egress             *EgressPolicy
	// Transport (construction-time only)
	MaxIdleConns          int
	MaxIdleConnsPerHost   int
	MaxConnsPerHost       int
	IdleConnTimeout       time.Duration
	DialTimeout           time.Duration
	DialKeepAlive         time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	ExpectContinueTimeout time.Duration
	DisableKeepAlives     bool
	DisableCompression    bool
	ForceHTTP2            *bool // nil = true
	Proxy                 func(*http.Request) (*url.URL, error)
	HTTPClient            *http.Client // full override; other transport fields ignored
}

type ClientOption func(*ClientConfig)

func ClientWithConfig(cfg ClientConfig) ClientOption {
	return func(c *ClientConfig) { *c = cfg }
}
func ClientRetries(n int) ClientOption             { return func(c *ClientConfig) { c.Retries = n } }
func ClientBaseDelay(d time.Duration) ClientOption { return func(c *ClientConfig) { c.BaseDelay = d } }
func ClientMaxDelay(d time.Duration) ClientOption  { return func(c *ClientConfig) { c.MaxDelay = d } }
func ClientAllowPrivate(b bool) ClientOption       { return func(c *ClientConfig) { c.AllowPrivate = b } }
func ClientHeaders(h map[string]string) ClientOption {
	return func(c *ClientConfig) { c.Headers = h }
}
func ClientHeader(k, v string) ClientOption {
	return func(c *ClientConfig) {
		if c.Headers == nil {
			c.Headers = map[string]string{}
		}
		c.Headers[k] = v
	}
}
func ClientUserAgent(s string) ClientOption { return func(c *ClientConfig) { c.UserAgent = s } }
func ClientMaxConcurrent(n int) ClientOption {
	return func(c *ClientConfig) { c.MaxConcurrent = n }
}
func ClientQueueTimeout(d time.Duration) ClientOption {
	return func(c *ClientConfig) { c.QueueTimeout = d }
}
func ClientTimeout(d time.Duration) ClientOption { return func(c *ClientConfig) { c.Timeout = d } }
func ClientCBThreshold(n int) ClientOption       { return func(c *ClientConfig) { c.CBThreshold = n } }
func ClientCBCooldown(d time.Duration) ClientOption {
	return func(c *ClientConfig) { c.CBCooldown = d }
}
func ClientHedgeAfter(d time.Duration) ClientOption {
	return func(c *ClientConfig) { c.HedgeAfter = d }
}
func ClientMaxResponseBytes(n int64) ClientOption {
	return func(c *ClientConfig) { c.MaxResponseBytes = n }
}
func ClientMaxRedirects(n int) ClientOption { return func(c *ClientConfig) { c.MaxRedirects = n } }
func ClientRetryNonIdempotent(b bool) ClientOption {
	return func(c *ClientConfig) { c.RetryNonIdempotent = b }
}
func ClientRetryStatuses(s []int) ClientOption {
	return func(c *ClientConfig) { c.RetryStatuses = s }
}
func ClientMaxIdleConns(n int) ClientOption { return func(c *ClientConfig) { c.MaxIdleConns = n } }
func ClientMaxIdleConnsPerHost(n int) ClientOption {
	return func(c *ClientConfig) { c.MaxIdleConnsPerHost = n }
}
func ClientMaxConnsPerHost(n int) ClientOption {
	return func(c *ClientConfig) { c.MaxConnsPerHost = n }
}
func ClientIdleConnTimeout(d time.Duration) ClientOption {
	return func(c *ClientConfig) { c.IdleConnTimeout = d }
}
func ClientDialTimeout(d time.Duration) ClientOption {
	return func(c *ClientConfig) { c.DialTimeout = d }
}
func ClientResponseHeaderTimeout(d time.Duration) ClientOption {
	return func(c *ClientConfig) { c.ResponseHeaderTimeout = d }
}
func ClientDisableKeepAlives(b bool) ClientOption {
	return func(c *ClientConfig) { c.DisableKeepAlives = b }
}
func ClientHTTPClient(h *http.Client) ClientOption {
	return func(c *ClientConfig) { c.HTTPClient = h }
}
func ClientEgressPolicy(p EgressPolicy) ClientOption {
	return func(c *ClientConfig) { c.Egress = &p }
}

func defaultClientConfig() ClientConfig {
	return ClientConfig{
		Retries: 3, BaseDelay: 200 * time.Millisecond, MaxDelay: 10 * time.Second,
		Headers: map[string]string{}, Timeout: 30 * time.Second,
		MaxIdleConns: 512, MaxIdleConnsPerHost: 128, MaxConnsPerHost: 256,
		IdleConnTimeout: 90 * time.Second, DialTimeout: 5 * time.Second,
		DialKeepAlive: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
	}
}

func NewClient(opts ...ClientOption) *Client {
	cfg := defaultClientConfig()
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	cl := &Client{
		Retries: cfg.Retries, BaseDelay: cfg.BaseDelay, MaxDelay: cfg.MaxDelay,
		AllowPrivate: cfg.AllowPrivate, Headers: cfg.Headers, UserAgent: cfg.UserAgent,
		MaxConcurrent: cfg.MaxConcurrent, QueueTimeout: cfg.QueueTimeout,
		Timeout: cfg.Timeout, CBThreshold: cfg.CBThreshold, CBCooldown: cfg.CBCooldown,
		HedgeAfter: cfg.HedgeAfter, MaxResponseBytes: cfg.MaxResponseBytes,
		MaxRedirects: cfg.MaxRedirects, RetryNonIdempotent: cfg.RetryNonIdempotent,
		RetryStatuses: cfg.RetryStatuses, Egress: cfg.Egress,
	}
	if cl.Headers == nil {
		cl.Headers = map[string]string{}
	}
	if cfg.HTTPClient != nil {
		cl.HTTP = cfg.HTTPClient
	} else {
		forceH2 := true
		if cfg.ForceHTTP2 != nil {
			forceH2 = *cfg.ForceHTTP2
		}
		proxy := cfg.Proxy
		if cfg.Egress != nil && len(cfg.Egress.AllowedHosts) > 0 {
			// A proxy re-resolves the target and defeats IP pinning /
			// allowlist enforcement; an explicit egress allowlist wins.
			proxy = nil
		}
		tr := &http.Transport{
			MaxIdleConns: cfg.MaxIdleConns, MaxIdleConnsPerHost: cfg.MaxIdleConnsPerHost,
			MaxConnsPerHost: cfg.MaxConnsPerHost, IdleConnTimeout: cfg.IdleConnTimeout,
			TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
			ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
			ExpectContinueTimeout: cfg.ExpectContinueTimeout,
			DisableKeepAlives:     cfg.DisableKeepAlives, DisableCompression: cfg.DisableCompression,
			ForceAttemptHTTP2: forceH2, Proxy: proxy,
			// Kavach egress plane: resolve once, validate every IP,
			// dial the pinned IP (no check-then-dial TOCTOU). Policy
			// is read at dial time so AllowPrivate/Egress edits apply.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return cl.egressPolicy().DialContextFor(cfg.DialTimeout)(ctx, network, addr)
			},
		}
		cl.HTTP = &http.Client{Transport: tr}
	}
	// Redirect guard is installed even for a caller-supplied client
	// (only if it has no policy of its own), so a public URL cannot
	// redirect the client into a private address.
	if cl.HTTP.CheckRedirect == nil {
		cl.HTTP.CheckRedirect = cl.checkRedirect
	}
	return cl
}

// CloseIdleConnections releases pooled connections.
func (cl *Client) CloseIdleConnections() {
	if cl.HTTP != nil {
		cl.HTTP.CloseIdleConnections()
	}
}

// egressPolicy is the effective Kavach policy for this client.
func (cl *Client) egressPolicy() EgressPolicy {
	p := EgressPolicy{AllowPrivate: cl.AllowPrivate}
	if cl.Egress != nil {
		p = *cl.Egress
		if cl.AllowPrivate {
			p.AllowPrivate = true
		}
	}
	return p
}

func (cl *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	max := cl.MaxRedirects
	if max == 0 {
		max = 10
	}
	if max < 0 || len(via) >= max {
		return http.ErrUseLastResponse
	}
	// Downgrade refusal, allowlist/local-name revalidation, and
	// credential strip on origin change. IP revalidation happens in
	// the pinned dialer for the redirect connection.
	p := cl.egressPolicy()
	p.MaxRedirects = max
	return p.checkRedirect(req, via)
}

// ---- bulkhead (dynamic limit, FIFO waiters, bounded wait) ----

var ErrBulkheadFull = errors.New("vayu: client bulkhead queue timeout")
var ErrCircuitOpen = errors.New("vayu: circuit breaker open")
var ErrResponseTooLarge = errors.New("vayu: response body exceeds MaxResponseBytes")

func (cl *Client) bulkheadLimit() int {
	if cl.MaxConcurrent <= 0 {
		return 256
	}
	return cl.MaxConcurrent
}

func (cl *Client) acquire(ctx context.Context) error {
	cl.semMu.Lock()
	if cl.semInUse < cl.bulkheadLimit() && len(cl.semWait) == 0 {
		cl.semInUse++
		cl.semMu.Unlock()
		return nil
	}
	ch := make(chan struct{}, 1)
	cl.semWait = append(cl.semWait, ch)
	cl.semMu.Unlock()

	var timeout <-chan time.Time
	if cl.QueueTimeout > 0 {
		t := time.NewTimer(cl.QueueTimeout)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-ch: // slot transferred by release()
		return nil
	case <-timeout:
		if cl.removeWaiter(ch) {
			cl.Stats.BulkheadRejected.Add(1)
			return ErrBulkheadFull
		}
		return nil // granted concurrently with timeout
	case <-ctx.Done():
		if cl.removeWaiter(ch) {
			cl.Stats.BulkheadRejected.Add(1)
			return ctx.Err()
		}
		return nil
	}
}

// removeWaiter reports whether ch was still queued (not yet granted).
func (cl *Client) removeWaiter(ch chan struct{}) bool {
	cl.semMu.Lock()
	defer cl.semMu.Unlock()
	for i, w := range cl.semWait {
		if w == ch {
			cl.semWait = append(cl.semWait[:i], cl.semWait[i+1:]...)
			return true
		}
	}
	return false
}

func (cl *Client) release() {
	cl.semMu.Lock()
	defer cl.semMu.Unlock()
	for len(cl.semWait) > 0 {
		next := cl.semWait[0]
		cl.semWait = cl.semWait[1:]
		select {
		case next <- struct{}{}: // hand slot directly to waiter
			return
		default: // waiter already gone; try next
		}
	}
	cl.semInUse--
}

// ---- circuit breaker (closed / open / half-open single probe) ----

type breaker struct {
	mu       sync.Mutex
	failures int
	openTill time.Time
	probing  bool // a half-open probe is in flight
}

func (cl *Client) breakerFor(host string) *breaker {
	b, _ := cl.breakers.LoadOrStore(host, &breaker{})
	return b.(*breaker)
}

// cbAllow admits the request, or rejects it. After cooldown exactly
// one probe is admitted; concurrent callers keep failing fast until
// the probe decides (success closes, failure re-opens).
func (cl *Client) cbAllow(host string) bool {
	b := cl.breakerFor(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if now.Before(b.openTill) {
		return false
	}
	if !b.openTill.IsZero() { // cooldown elapsed: half-open
		if b.probing {
			return false
		}
		b.probing = true
	}
	return true
}

func (cl *Client) cbSuccess(host string) {
	b := cl.breakerFor(host)
	b.mu.Lock()
	b.failures = 0
	b.openTill = time.Time{}
	b.probing = false
	b.mu.Unlock()
}

func (cl *Client) cbFailure(host string) {
	threshold := cl.CBThreshold
	if threshold <= 0 {
		threshold = 5
	}
	cooldown := cl.CBCooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	b := cl.breakerFor(host)
	b.mu.Lock()
	wasProbing := b.probing
	b.probing = false
	b.failures++
	if wasProbing || b.failures >= threshold {
		b.openTill = time.Now().Add(cooldown)
		b.failures = 0
		cl.Stats.CBOpen.Add(1)
	}
	b.mu.Unlock()
}

// CircuitState reports "closed", "open" or "half-open" for a host.
func (cl *Client) CircuitState(host string) string {
	b := cl.breakerFor(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openTill.IsZero() {
		return "closed"
	}
	if time.Now().Before(b.openTill) {
		return "open"
	}
	return "half-open"
}

type ClientRequest struct {
	Method         string
	URL            string
	Body           []byte
	Headers        map[string]string
	Timeout        time.Duration // per-attempt override (0 = client Timeout)
	IdempotencyKey string        // sent as Idempotency-Key; enables retry/hedge for any method
}

type ClientResult struct {
	Status  int
	Headers map[string][]string
	Body    []byte
	Err     error
	Index   int
}

// Header returns the first response header value matching key (case-insensitive).
func (r ClientResult) Header(key string) string {
	for k, vs := range r.Headers {
		if strings.EqualFold(k, key) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

func idempotentMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE", "QUERY":
		return true
	}
	return false
}

func (cl *Client) mayRetry(r ClientRequest) bool {
	return cl.RetryNonIdempotent || r.IdempotencyKey != "" || idempotentMethod(r.Method)
}

func (cl *Client) retryableStatus(status int) bool {
	if cl.RetryStatuses != nil {
		for _, s := range cl.RetryStatuses {
			if s == status {
				return true
			}
		}
		return false
	}
	switch status {
	case 408, 425, 429, 500, 502, 503, 504:
		return true
	}
	return false
}

func (cl *Client) Do(method, rawURL string, body []byte) (int, []byte, error) {
	return cl.DoContext(context.Background(), ClientRequest{Method: method, URL: rawURL, Body: body})
}

func (cl *Client) DoContext(ctx context.Context, r ClientRequest) (int, []byte, error) {
	res, err := cl.DoResponse(ctx, r)
	return res.Status, res.Body, err
}

// DoResponse executes r and returns status, cloned response headers, and body.
func (cl *Client) DoResponse(ctx context.Context, r ClientRequest) (ClientResult, error) {
	if r.Method == "" {
		r.Method = "GET"
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return ClientResult{}, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ClientResult{}, Err(400, "unsupported URL scheme: "+u.Scheme)
	}
	if u.Host == "" {
		return ClientResult{}, Err(400, "missing URL host")
	}
	if !cl.AllowPrivate {
		if err := cl.ssrfCheck(u.Hostname()); err != nil {
			return ClientResult{}, err
		}
	}
	host := u.Host
	if !cl.cbAllow(host) {
		cl.Stats.Errors.Add(1)
		cl.Stats.CBRejected.Add(1)
		return ClientResult{}, ErrCircuitOpen
	}
	if err := cl.acquire(ctx); err != nil {
		// A rejected half-open probe must not wedge the breaker.
		cl.cbReleaseProbe(host)
		cl.Stats.Errors.Add(1)
		return ClientResult{}, err
	}
	defer cl.release()

	cl.Stats.Requests.Add(1)
	retries := cl.Retries
	if retries < 0 || !cl.mayRetry(r) {
		retries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			cl.Stats.Retries.Add(1)
			if err := cl.backoff(ctx, attempt, lastErr); err != nil {
				cl.cbReleaseProbe(host)
				cl.Stats.Errors.Add(1)
				return ClientResult{}, err
			}
		}
		status, hdrs, data, retryAfter, err := cl.attempt(ctx, r)
		if err != nil {
			if ctx.Err() != nil {
				cl.cbReleaseProbe(host)
				cl.Stats.Errors.Add(1)
				return ClientResult{}, ctx.Err()
			}
			lastErr = &retryHint{err: err, after: retryAfter}
			continue
		}
		if cl.retryableStatus(status) && attempt < retries {
			lastErr = &retryHint{err: Err(status, "upstream error"), after: retryAfter}
			continue
		}
		if status >= 500 {
			cl.cbFailure(host)
			cl.Stats.Errors.Add(1)
		} else {
			cl.cbSuccess(host)
			cl.Stats.Successes.Add(1)
		}
		return ClientResult{Status: status, Headers: hdrs, Body: data}, nil
	}
	cl.cbFailure(host)
	cl.Stats.Errors.Add(1)
	if h, ok := lastErr.(*retryHint); ok {
		return ClientResult{}, h.err
	}
	return ClientResult{}, lastErr
}

// cbReleaseProbe frees a half-open probe slot without recording a
// success or failure (caller cancelled / bulkhead rejected).
func (cl *Client) cbReleaseProbe(host string) {
	b := cl.breakerFor(host)
	b.mu.Lock()
	b.probing = false
	b.mu.Unlock()
}

type retryHint struct {
	err   error
	after time.Duration
}

func (e *retryHint) Error() string { return e.err.Error() }

func (cl *Client) backoff(ctx context.Context, attempt int, lastErr error) error {
	base := cl.BaseDelay
	if base <= 0 {
		base = 200 * time.Millisecond
	}
	maxDelay := cl.MaxDelay
	if maxDelay <= 0 {
		maxDelay = 10 * time.Second
	}
	delay := base
	for i := 1; i < attempt && delay < maxDelay; i++ {
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if h, ok := lastErr.(*retryHint); ok && h.after > delay {
		delay = h.after
		if delay > maxDelay {
			delay = maxDelay
		}
	}
	// Full jitter in [delay/2, delay].
	delay = delay/2 + time.Duration(rand.Int63n(int64(delay/2)+1))
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func (cl *Client) attempt(ctx context.Context, r ClientRequest) (int, map[string][]string, []byte, time.Duration, error) {
	if cl.HedgeAfter > 0 && cl.mayRetry(r) {
		type res struct {
			s     int
			h     map[string][]string
			b     []byte
			after time.Duration
			e     error
		}
		ctx1, cancel1 := context.WithCancel(ctx)
		ctx2, cancel2 := context.WithCancel(ctx)
		defer cancel1()
		defer cancel2()
		ch := make(chan res, 2)
		go func() { s, h, b, a, e := cl.attemptOnce(ctx1, r); ch <- res{s, h, b, a, e} }()
		timer := time.NewTimer(cl.HedgeAfter)
		defer timer.Stop()
		select {
		case v := <-ch:
			return v.s, v.h, v.b, v.after, v.e
		case <-timer.C:
			cl.Stats.Hedged.Add(1)
			go func() { s, h, b, a, e := cl.attemptOnce(ctx2, r); ch <- res{s, h, b, a, e} }()
			v := <-ch
			return v.s, v.h, v.b, v.after, v.e
		case <-ctx.Done():
			return 0, nil, nil, 0, ctx.Err()
		}
	}
	return cl.attemptOnce(ctx, r)
}

func (cl *Client) attemptOnce(ctx context.Context, r ClientRequest) (int, map[string][]string, []byte, time.Duration, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = cl.Timeout
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	var rdr io.Reader
	if r.Body != nil {
		rdr = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, rdr)
	if err != nil {
		return 0, nil, nil, 0, err
	}
	for k, v := range cl.Headers {
		req.Header.Set(k, v)
	}
	if cl.UserAgent != "" && req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", cl.UserAgent)
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	if r.IdempotencyKey != "" {
		req.Header.Set("Idempotency-Key", r.IdempotencyKey)
	}
	hc := cl.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, nil, 0, err
	}
	defer resp.Body.Close()
	hdrs := resp.Header.Clone()
	after := parseRetryAfter(resp.Header.Get("Retry-After"))
	maxBytes := cl.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = 32 << 20
	}
	var data []byte
	if maxBytes > 0 {
		data, err = io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err == nil && int64(len(data)) > maxBytes {
			return resp.StatusCode, hdrs, nil, after, ErrResponseTooLarge
		}
	} else {
		data, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		return resp.StatusCode, hdrs, nil, after, err
	}
	return resp.StatusCode, hdrs, data, after, nil
}

// DoAll runs requests in parallel with a bounded worker pool
// (MaxConcurrent workers at most, never one goroutine per request
// beyond that), results in request order.
func (cl *Client) DoAll(ctx context.Context, reqs []ClientRequest) []ClientResult {
	results := make([]ClientResult, len(reqs))
	if len(reqs) == 0 {
		return results
	}
	workers := cl.bulkheadLimit()
	if workers > len(reqs) {
		workers = len(reqs)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				s, b, e := cl.DoContext(ctx, reqs[i])
				results[i] = ClientResult{Status: s, Body: b, Err: e, Index: i}
			}
		}()
	}
	for i := range reqs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

// DoBalanced round-robins across base URLs and fails over to the
// next endpoint on transport error, open circuit or 5xx.
func (cl *Client) DoBalanced(method string, bases []string, path string, body []byte) (int, []byte, error) {
	return cl.DoBalancedContext(context.Background(),
		ClientRequest{Method: method, Body: body}, bases, path)
}

func (cl *Client) DoBalancedContext(ctx context.Context, r ClientRequest, bases []string, path string) (int, []byte, error) {
	if len(bases) == 0 {
		return 0, nil, Err(500, "no endpoints")
	}
	start := cl.rr.Add(1) - 1
	var lastErr error
	var lastStatus int
	var lastBody []byte
	for i := 0; i < len(bases); i++ {
		base := strings.TrimSuffix(bases[(start+uint64(i))%uint64(len(bases))], "/")
		req := r
		req.URL = base + path
		status, data, err := cl.DoContext(ctx, req)
		if err == nil && status < 500 {
			return status, data, nil
		}
		if i+1 < len(bases) {
			cl.Stats.Failovers.Add(1)
		}
		lastStatus, lastBody, lastErr = status, data, err
		if ctx.Err() != nil {
			break
		}
		// Non-idempotent requests are not replayed on another
		// endpoint unless they carry an idempotency key.
		if !cl.mayRetry(r) {
			break
		}
	}
	return lastStatus, lastBody, lastErr
}

func (cl *Client) Get(url string) (int, []byte, error) { return cl.Do("GET", url, nil) }
func (cl *Client) Post(url string, body []byte) (int, []byte, error) {
	return cl.Do("POST", url, body)
}

// ---- SSRF guard ----

type dnsEntry struct {
	ips []net.IP
	at  time.Time
}

// ssrfCheck blocks private/loopback/link-local/unspecified targets,
// including hostnames that resolve to them (cached 30s). Note: DNS
// can still rebind between check and dial; for hostile-DNS threat
// models also pin egress at the network layer.
func (cl *Client) ssrfCheck(host string) error {
	if host == "" {
		return Err(400, "missing host")
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return Err(403, "ssrf: private host blocked")
	}
	if ip := net.ParseIP(host); ip != nil {
		if blockedIP(ip) {
			return Err(403, "ssrf: private IP blocked")
		}
		return nil
	}
	var ips []net.IP
	if v, ok := cl.dnsCache.Load(lower); ok {
		if e := v.(dnsEntry); time.Since(e.at) < 30*time.Second {
			ips = e.ips
		}
	}
	if ips == nil {
		resolved, err := net.DefaultResolver.LookupIP(context.Background(), "ip", host)
		if err != nil {
			return err
		}
		ips = resolved
		cl.dnsCache.Store(lower, dnsEntry{ips: ips, at: time.Now()})
	}
	for _, ip := range ips {
		if blockedIP(ip) {
			return Err(403, "ssrf: host resolves to private IP")
		}
	}
	return nil
}

func blockedIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func ssrfCheckHost(host string) error {
	cl := &Client{}
	return cl.ssrfCheck(host)
}
