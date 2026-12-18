package cluster

import (
	"crypto/tls"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/vayu"
)

var ErrMaxHops = errors.New("cluster: max forwarding hops exceeded")

const (
	HeaderHop   = "X-Vayu-Hop"
	HeaderFence = "X-Vayu-Fence"
)

// Forwarder proxies requests for non-local shard owners with hop-loop protection
// over vayu's raw HTTP/1.1 transport (no net/http).
type Forwarder struct {
	timeout time.Duration
	tlsCfg  *tls.Config
	maxHops int
}

type ForwarderOption func(*Forwarder)

func ForwarderMaxHops(n int) ForwarderOption {
	return func(f *Forwarder) {
		if n > 0 {
			f.maxHops = n
		}
	}
}

func ForwarderTLS(cfg *tls.Config) ForwarderOption {
	return func(f *Forwarder) {
		f.tlsCfg = cfg
	}
}

func NewForwarder(timeout time.Duration, opts ...ForwarderOption) *Forwarder {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	f := &Forwarder{
		timeout: timeout,
		maxHops: 3,
	}
	for _, o := range opts {
		o(f)
	}
	return f
}

// Forward relays the request on c to targetBaseURL and writes the response back to c.
func (f *Forwarder) Forward(c vayu.Ctx, targetBaseURL string, fence uint64) error {
	hops := 0
	if raw := c.Get(HeaderHop); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			hops = n
		}
	}
	if hops >= f.maxHops {
		return ErrMaxHops
	}

	target := strings.TrimRight(targetBaseURL, "/") + c.Path()
	hdrs := make(map[string][]string, len(c.Headers())+2)
	for k, vs := range c.Headers() {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Connection") {
			continue
		}
		hdrs[k] = vs
	}
	hdrs[HeaderHop] = []string{strconv.Itoa(hops + 1)}
	if fence > 0 {
		hdrs[HeaderFence] = []string{strconv.FormatUint(fence, 10)}
	}

	resp, err := vayu.SendRawHTTP(c.Context(), c.Method(), target, hdrs, c.Body(), f.timeout, f.tlsCfg)
	if err != nil {
		return err
	}
	for k, vs := range resp.Headers {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Connection") {
			continue
		}
		if len(vs) > 0 {
			c.Set(k, vs[0])
		}
	}
	c.Status(resp.Status)
	return c.SendBytes(resp.Body)
}
