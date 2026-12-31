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
	timeout  time.Duration
	tlsCfg   *tls.Config
	maxHops  int
	hop      HopConfig
	verifier *hopVerifier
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

// ForwarderHop sets the Kavach hop-proof config: signing secret/key,
// credential forwarding, plaintext allowance. With a secret/key set,
// forwarded requests carry a signed proof, incoming hop/fence
// headers are trusted only with a valid proof, and http:// targets
// are refused unless AllowPlaintext is explicit (TLS enforced).
func ForwarderHop(cfg HopConfig) ForwarderOption {
	return func(f *Forwarder) {
		f.hop = cfg
		f.verifier = newHopVerifier(cfg)
	}
}

func ForwarderSecret(secret []byte) ForwarderOption {
	return ForwarderHop(HopConfig{Secret: secret})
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
	if f.hop.signing() || len(f.hop.VerifyKey) > 0 {
		// Hop/fence headers are trusted only with a valid proof.
		if f.verifier == nil {
			f.verifier = newHopVerifier(f.hop)
		}
		proof, present, err := f.verifier.verify(c, time.Now())
		if err != nil {
			return err
		}
		if present {
			hops = proof.Hops
		}
		if !f.hop.AllowPlaintext && !strings.HasPrefix(strings.ToLower(targetBaseURL), "https://") {
			return ErrHopPlaintext
		}
	} else if raw := c.Get(HeaderHop); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			hops = n
		}
	}
	if hops >= f.maxHops {
		return ErrMaxHops
	}

	target := strings.TrimRight(targetBaseURL, "/") + c.Path()
	hdrs := make(map[string][]string, len(c.Headers())+6)
	for k, vs := range c.Headers() {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Connection") {
			continue
		}
		// Caller credentials never cross to a peer by default, and
		// incoming hop-proof headers are replaced, never relayed.
		if !f.hop.ForwardCredentials && (strings.EqualFold(k, "Authorization") ||
			strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Proxy-Authorization")) {
			continue
		}
		switch {
		case strings.EqualFold(k, HeaderHop), strings.EqualFold(k, HeaderFence),
			strings.EqualFold(k, HeaderHopProof), strings.EqualFold(k, HeaderHopTS),
			strings.EqualFold(k, HeaderHopNonce), strings.EqualFold(k, HeaderHopAlg):
			continue
		}
		hdrs[k] = vs
	}
	hdrs[HeaderHop] = []string{strconv.Itoa(hops + 1)}
	if fence > 0 {
		hdrs[HeaderFence] = []string{strconv.FormatUint(fence, 10)}
	}
	if f.hop.signing() {
		proofHdrs, err := f.hop.signHop(c.Method(), c.Path(), c.Body(), hops+1, fence, time.Now())
		if err != nil {
			return err
		}
		for k, vs := range proofHdrs {
			hdrs[k] = vs
		}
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
