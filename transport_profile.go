package vayu

// Kavach P2 transport profile (v7.3.0): TLS 1.3-only secure profile,
// explicitly-named legacy TLS 1.2 listener, negotiation telemetry with
// downgrade/non-PQ alerts, ECH key generation/rotation + DNS HTTPS
// record publication, managed OCSP stapling, SPIFFE SVID mTLS, and
// per-route 0-RTT replay-safe policy.
//
// Lean-path invariant: nothing here runs unless an app opts in by
// building a SecurityProfile / LegacyTLSListener / ReplaySafe route.
// Plain routes and the default listener gain no allocations from this
// file. CurvePreferences is deliberately never set anywhere in this
// file: leaving it nil inherits Go's hybrid post-quantum key exchange
// (X25519MLKEM768 and successors) and its future defaults.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Negotiation telemetry
// ---------------------------------------------------------------------------

// NegotiationAlert is raised (via SecurityProfile.OnAlert and counted in
// telemetry) when a negotiated connection is weaker than the profile
// expects: below TLS 1.3, a non-post-quantum key exchange, or ECH not
// accepted where the profile requires it.
type NegotiationAlert struct {
	Time        time.Time
	Reason      string // "tls-version" | "non-pq-kex" | "ech-not-accepted"
	Version     uint16
	CurveID     tls.CurveID
	ECHAccepted bool
	ServerName  string
	RemoteAddr  string
}

// NegotiationCount is one telemetry bucket.
type NegotiationCount struct {
	Version     uint16
	CurveID     tls.CurveID
	ECHAccepted bool
	Count       uint64
}

type negotiationKey struct {
	version uint16
	curve   tls.CurveID
	ech     bool
}

// NegotiationTelemetry records negotiated TLS version / key-exchange
// group / ECH acceptance per connection. It is safe for concurrent use
// and is only touched on connections that use a profile carrying it
// (once per handshake, never per request).
//
// Honest limit: crypto/tls reports ECHAccepted reliably on the client
// side; on the server side the field reflects whatever the stdlib
// populates for the connection, so a server-side "ECH not accepted"
// count can mean "not reported" rather than "rejected". Treat the ECH
// dimension as advisory on servers until the stdlib guarantees it.
type NegotiationTelemetry struct {
	mu      sync.Mutex
	counts  map[negotiationKey]uint64
	total   atomic.Uint64
	pq      atomic.Uint64
	downgrd atomic.Uint64
	alerts  atomic.Uint64
}

// NewNegotiationTelemetry returns an empty telemetry recorder.
func NewNegotiationTelemetry() *NegotiationTelemetry {
	return &NegotiationTelemetry{counts: map[negotiationKey]uint64{}}
}

// IsPQCurve reports whether a negotiated group is a post-quantum (or
// hybrid PQ) key exchange known to this build.
func IsPQCurve(c tls.CurveID) bool {
	switch c {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	// ML-KEM-768 pure (0x0201) has no exported constant in every Go
	// version; match the IANA code point directly.
	return c == 0x0201
}

// Record folds one connection state into the counters. It returns the
// alerts the connection raises against a TLS 1.3 + PQ expectation
// (empty for a fully conforming connection). Recording never fails and
// never blocks the handshake path beyond a short mutex.
func (t *NegotiationTelemetry) Record(state tls.ConnectionState) []NegotiationAlert {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	if t.counts == nil {
		t.counts = map[negotiationKey]uint64{}
	}
	t.counts[negotiationKey{state.Version, state.CurveID, state.ECHAccepted}]++
	t.mu.Unlock()
	t.total.Add(1)
	var alerts []NegotiationAlert
	if state.Version < tls.VersionTLS13 {
		t.downgrd.Add(1)
		alerts = append(alerts, NegotiationAlert{Reason: "tls-version"})
	}
	if IsPQCurve(state.CurveID) {
		t.pq.Add(1)
	} else if state.Version >= tls.VersionTLS13 {
		// Non-PQ on TLS 1.3 is the signal worth alerting on; TLS 1.2
		// has no PQ groups at all and is already counted above.
		alerts = append(alerts, NegotiationAlert{Reason: "non-pq-kex"})
	}
	for i := range alerts {
		alerts[i].Time = time.Now()
		alerts[i].Version = state.Version
		alerts[i].CurveID = state.CurveID
		alerts[i].ECHAccepted = state.ECHAccepted
		alerts[i].ServerName = state.ServerName
	}
	if len(alerts) > 0 {
		t.alerts.Add(uint64(len(alerts)))
	}
	return alerts
}

// Snapshot returns the per-(version, curve, ECH) buckets, sorted.
func (t *NegotiationTelemetry) Snapshot() []NegotiationCount {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	out := make([]NegotiationCount, 0, len(t.counts))
	for k, n := range t.counts {
		out = append(out, NegotiationCount{k.version, k.curve, k.ech, n})
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].CurveID != out[j].CurveID {
			return out[i].CurveID < out[j].CurveID
		}
		return !out[i].ECHAccepted && out[j].ECHAccepted
	})
	return out
}

// Totals returns (connections, PQ-negotiated, below-TLS1.3, alerts).
func (t *NegotiationTelemetry) Totals() (total, pq, downgraded, alerts uint64) {
	if t == nil {
		return 0, 0, 0, 0
	}
	return t.total.Load(), t.pq.Load(), t.downgrd.Load(), t.alerts.Load()
}

// PQShare is the fraction of recorded connections that negotiated a PQ
// key exchange (0 when nothing recorded). This is the number to alert
// on trending down: it detects silent PQ stripping by middleboxes or
// client regressions that a version check alone would miss.
func (t *NegotiationTelemetry) PQShare() float64 {
	if t == nil || t.total.Load() == 0 {
		return 0
	}
	return float64(t.pq.Load()) / float64(t.total.Load())
}

// ---------------------------------------------------------------------------
// SecurityProfile
// ---------------------------------------------------------------------------

// SecurityProfile is the Kavach secure transport profile: TLS 1.3 only,
// CurvePreferences left nil (PQ hybrid inherited), optional ECH, OCSP
// stapling, SVID mTLS, and negotiation telemetry. Build one with
// NewSecurityProfile + option funcs, or fill the struct and call
// Validate before TLSConfig. Validate/TLSConfig fail closed: a profile
// that would negotiate below TLS 1.3, pin CurvePreferences, skip
// verification, or require ECH/PQ without the machinery to enforce it
// is rejected rather than silently weakened.
//
// TLS 1.2 exists only behind LegacyTLSListener (below): downgrade is a
// deployment decision on a separate listener, never negotiation.
type SecurityProfile struct {
	Name         string
	Certificates []tls.Certificate
	// GetCertificate, if set, takes precedence over Certificates
	// (e.g. CertManager / OCSPStapler wrapping). The stapler, when
	// also set, wraps whichever source wins.
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	NextProtos     []string // default ["h2", "http/1.1"]
	ClientAuth     tls.ClientAuthType
	ClientCAs      *x509.CertPool
	RootCAs        *x509.CertPool // client-side use
	ServerName     string         // client-side use

	// RequirePQ rejects handshakes that negotiate a classical-only
	// key exchange. Off by default (alert-only via telemetry) because
	// most of today's clients are classical-only; turn it on for
	// service-to-service profiles where both ends are controlled.
	RequirePQ bool
	// RequireECH rejects connections where ECH was not accepted.
	// Server-side stdlib reporting of ECH acceptance is not
	// guaranteed (see NegotiationTelemetry), so this is intended for
	// client profiles; Validate requires an ECH ring or config list
	// to be present when it is set on a server profile.
	RequireECH bool

	ECH       *ECHKeyRing
	OCSP      *OCSPStapler
	Telemetry *NegotiationTelemetry
	// OnAlert receives downgrade / non-PQ / ECH alerts. Called from
	// the handshake goroutine; keep it fast and non-blocking.
	OnAlert func(NegotiationAlert)

	// VerifyPeerCertificate is chained after normal verification
	// (SPIFFE option installs its check here and in
	// verifyConnection, because VerifyPeerCertificate is skipped on
	// resumed connections).
	VerifyPeerCertificate func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error

	verifyConnection func(tls.ConnectionState) error
	legacy           bool // set only by the legacy constructor
	minVersion       uint16
	maxVersion       uint16
}

// SecurityProfileOption configures a SecurityProfile (config-struct +
// config-funcs convention).
type SecurityProfileOption func(*SecurityProfile) error

// NewSecurityProfile builds and validates a TLS 1.3-only profile.
func NewSecurityProfile(opts ...SecurityProfileOption) (SecurityProfile, error) {
	p := SecurityProfile{Name: "kavach-secure", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13}
	for _, o := range opts {
		if o == nil {
			return p, errors.New("vayu: nil SecurityProfileOption")
		}
		if err := o(&p); err != nil {
			return p, err
		}
	}
	return p, p.Validate()
}

// WithCertificates sets the server certificate chain(s).
func WithCertificates(certs ...tls.Certificate) SecurityProfileOption {
	return func(p *SecurityProfile) error { p.Certificates = certs; return nil }
}

// WithGetCertificate sets a dynamic certificate source.
func WithGetCertificate(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) SecurityProfileOption {
	return func(p *SecurityProfile) error { p.GetCertificate = fn; return nil }
}

// WithNextProtos overrides ALPN (e.g. ["h3"] for HTTP/3).
func WithNextProtos(protos ...string) SecurityProfileOption {
	return func(p *SecurityProfile) error { p.NextProtos = protos; return nil }
}

// WithECH attaches an ECH key ring (rotation-aware).
func WithECH(ring *ECHKeyRing) SecurityProfileOption {
	return func(p *SecurityProfile) error { p.ECH = ring; return nil }
}

// WithOCSPStapler attaches managed OCSP stapling.
func WithOCSPStapler(s *OCSPStapler) SecurityProfileOption {
	return func(p *SecurityProfile) error { p.OCSP = s; return nil }
}

// WithNegotiationTelemetry attaches a telemetry recorder (created if nil
// is passed explicitly? No: nil is an error, fail closed on typos).
func WithNegotiationTelemetry(t *NegotiationTelemetry, onAlert func(NegotiationAlert)) SecurityProfileOption {
	return func(p *SecurityProfile) error {
		if t == nil {
			return errors.New("vayu: WithNegotiationTelemetry(nil)")
		}
		p.Telemetry, p.OnAlert = t, onAlert
		return nil
	}
}

// WithRequirePQ makes non-PQ key exchange a handshake failure.
func WithRequirePQ() SecurityProfileOption {
	return func(p *SecurityProfile) error { p.RequirePQ = true; return nil }
}

// Validate fails closed on any profile that would weaken the channel.
func (p SecurityProfile) Validate() error {
	if p.legacy {
		if p.minVersion < tls.VersionTLS12 {
			return fmt.Errorf("vayu: legacy profile min version %#x below TLS 1.2", p.minVersion)
		}
	} else if p.minVersion != 0 && p.minVersion < tls.VersionTLS13 {
		return errors.New("vayu: secure profile must be TLS 1.3-only; TLS 1.2 requires LegacyTLSListener")
	}
	if p.maxVersion != 0 && p.minVersion != 0 && p.maxVersion < p.minVersion {
		return errors.New("vayu: security profile max version below min version")
	}
	if p.ClientAuth == tls.RequireAndVerifyClientCert && p.ClientCAs == nil && p.VerifyPeerCertificate == nil {
		return errors.New("vayu: RequireAndVerifyClientCert without ClientCAs or verifier would reject every client")
	}
	if p.RequireECH && p.ECH == nil && !p.legacy {
		return errors.New("vayu: RequireECH without an ECH key ring cannot be enforced")
	}
	if p.ECH != nil && p.legacy {
		return errors.New("vayu: ECH requires TLS 1.3; not available on the legacy listener")
	}
	return nil
}

// TLSConfig materialises the profile. CurvePreferences is left nil on
// purpose (asserted in tests): pinning it would freeze out PQ groups.
func (p SecurityProfile) TLSConfig() (*tls.Config, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	minV, maxV := p.minVersion, p.maxVersion
	if minV == 0 {
		if p.legacy {
			minV = tls.VersionTLS12
		} else {
			minV, maxV = tls.VersionTLS13, tls.VersionTLS13
		}
	}
	protos := p.NextProtos
	if len(protos) == 0 {
		protos = []string{"h2", "http/1.1"}
	}
	cfg := &tls.Config{
		MinVersion:             minV,
		MaxVersion:             maxV,
		NextProtos:             append([]string(nil), protos...),
		Certificates:           p.Certificates,
		GetCertificate:         p.GetCertificate,
		ClientAuth:             p.ClientAuth,
		ClientCAs:              p.ClientCAs,
		RootCAs:                p.RootCAs,
		ServerName:             p.ServerName,
		VerifyPeerCertificate:  p.VerifyPeerCertificate,
		SessionTicketsDisabled: p.verifyConnection != nil, // resumed conns skip VerifyPeerCertificate
		// CurvePreferences: intentionally nil.
	}
	if p.OCSP != nil {
		cfg.GetCertificate = p.OCSP.WrapGetCertificate(cfg.GetCertificate, cfg.Certificates)
		cfg.Certificates = nil
	}
	if p.ECH != nil {
		ring := p.ECH
		cfg.GetEncryptedClientHelloKeys = func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			keys := ring.Keys()
			if len(keys) == 0 {
				return nil, errors.New("vayu: ECH key ring empty")
			}
			return keys, nil
		}
	}
	telemetry, onAlert, requirePQ, requireECH, extra := p.Telemetry, p.OnAlert, p.RequirePQ, p.RequireECH, p.verifyConnection
	if telemetry != nil || requirePQ || requireECH || extra != nil {
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if telemetry != nil {
				for _, a := range telemetry.Record(state) {
					if onAlert != nil {
						onAlert(a)
					}
				}
			} else if onAlert != nil {
				// Alerting without a recorder still works.
				probe := NewNegotiationTelemetry()
				for _, a := range probe.Record(state) {
					onAlert(a)
				}
			}
			if requirePQ && !IsPQCurve(state.CurveID) {
				return fmt.Errorf("vayu: profile requires post-quantum key exchange, negotiated %s", state.CurveID)
			}
			if requireECH && !state.ECHAccepted {
				return errors.New("vayu: profile requires ECH, not accepted")
			}
			if extra != nil {
				return extra(state)
			}
			return nil
		}
	}
	return cfg, nil
}

// ApplyTo hardens an existing tls.Config to this profile, rejecting
// (not silently fixing) settings that contradict it: pinned
// CurvePreferences, InsecureSkipVerify, renegotiation, or a version
// floor below the profile's. The input is not mutated.
func (p SecurityProfile) ApplyTo(base *tls.Config) (*tls.Config, error) {
	if base == nil {
		return p.TLSConfig()
	}
	if len(base.CurvePreferences) > 0 {
		return nil, errors.New("vayu: CurvePreferences is pinned; leave it nil so PQ key exchange is inherited")
	}
	if base.InsecureSkipVerify {
		return nil, errors.New("vayu: InsecureSkipVerify contradicts security profile")
	}
	if base.Renegotiation != tls.RenegotiateNever {
		return nil, errors.New("vayu: TLS renegotiation contradicts security profile")
	}
	merged := p
	if len(merged.Certificates) == 0 {
		merged.Certificates = base.Certificates
	}
	if merged.GetCertificate == nil {
		merged.GetCertificate = base.GetCertificate
	}
	if len(merged.NextProtos) == 0 {
		merged.NextProtos = base.NextProtos
	}
	if merged.ClientCAs == nil {
		merged.ClientCAs = base.ClientCAs
	}
	if merged.RootCAs == nil {
		merged.RootCAs = base.RootCAs
	}
	if merged.ServerName == "" {
		merged.ServerName = base.ServerName
	}
	if merged.VerifyPeerCertificate == nil {
		merged.VerifyPeerCertificate = base.VerifyPeerCertificate
	}
	if !merged.legacy && base.MinVersion != 0 && base.MinVersion < tls.VersionTLS13 {
		return nil, errors.New("vayu: base config allows below TLS 1.3; use LegacyTLSListener for TLS 1.2")
	}
	return merged.TLSConfig()
}

// HTTP3TLSConfig is TLSConfig with ALPN h3. The same config (including
// ECH keys and telemetry VerifyConnection) is handed to the QUIC TLS
// stack by StartHTTP3TLS, which clones it and forces TLS 1.3 + h3.
// Honest limit: whether ECH is actually negotiated over QUIC depends
// on the stdlib QUIC TLS implementation honouring
// GetEncryptedClientHelloKeys; the wiring is present, live H3 ECH is
// not proven by this package's tests.
func (p SecurityProfile) HTTP3TLSConfig() (*tls.Config, error) {
	p.NextProtos = []string{"h3"}
	return p.TLSConfig()
}

// StartSecureTLSListener starts a TLS 1.3-only listener from a profile.
func (a *App) StartSecureTLSListener(addr string, p SecurityProfile) error {
	if p.legacy {
		return errors.New("vayu: legacy profile must use LegacyTLSListener")
	}
	cfg, err := p.TLSConfig()
	if err != nil {
		return err
	}
	return a.StartTLSConfig(addr, cfg)
}

// ---------------------------------------------------------------------------
// Legacy TLS 1.2 listener (explicit, separate)
// ---------------------------------------------------------------------------

// LegacyTLSListener is the ONLY way to serve TLS 1.2: a separate,
// explicitly named listener so downgrade is a deployment decision,
// never negotiation on the secure listener. It still refuses anything
// below TLS 1.2, leaves CurvePreferences nil, and records telemetry so
// legacy traffic share is measurable (and can be driven to zero).
type LegacyTLSListener struct {
	Addr    string
	Profile SecurityProfile
}

// NewLegacyTLSListener builds a legacy (TLS 1.2 floor) listener.
// Options are the same SecurityProfileOptions; ECH/RequirePQ options
// are rejected by Validate for legacy profiles.
func NewLegacyTLSListener(addr string, opts ...SecurityProfileOption) (*LegacyTLSListener, error) {
	if addr == "" {
		return nil, errors.New("vayu: LegacyTLSListener requires an address")
	}
	p := SecurityProfile{Name: "kavach-legacy-tls12", legacy: true, minVersion: tls.VersionTLS12, maxVersion: 0}
	for _, o := range opts {
		if err := o(&p); err != nil {
			return nil, err
		}
	}
	if p.RequirePQ {
		return nil, errors.New("vayu: RequirePQ cannot be satisfied on a TLS 1.2 listener")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &LegacyTLSListener{Addr: addr, Profile: p}, nil
}

// TLSConfig materialises the legacy config (Min TLS 1.2).
func (l *LegacyTLSListener) TLSConfig() (*tls.Config, error) { return l.Profile.TLSConfig() }

// Start serves the legacy listener on app.
func (l *LegacyTLSListener) Start(a *App) error {
	cfg, err := l.TLSConfig()
	if err != nil {
		return err
	}
	return a.StartTLSConfig(l.Addr, cfg)
}

// ---------------------------------------------------------------------------
// ECH key generation / rotation / DNS publication
// ---------------------------------------------------------------------------

// ECHKey is one generated ECH keypair + its encoded ECHConfig.
type ECHKey struct {
	ConfigID   uint8
	PublicName string
	CreatedAt  time.Time
	// Config is the marshalled ECHConfig (single config, as
	// tls.EncryptedClientHelloKey.Config expects).
	Config []byte
	// ConfigList is the ECHConfigList (length-prefixed) published in
	// DNS HTTPS ech= and given to clients.
	ConfigList []byte
	key        tls.EncryptedClientHelloKey
}

// GenerateECHKey creates an X25519 ECH keypair and encodes its
// ECHConfig (draft-ietf-tls-esni, version 0xfe0d) with HPKE suite
// DHKEM(X25519,HKDF-SHA256) + HKDF-SHA256 + {AES-128-GCM,
// ChaCha20Poly1305} — the suites crypto/tls supports. The private key
// is the raw 32-byte X25519 scalar, which is HPKE's
// DeserializePrivateKey form for this KEM.
func GenerateECHKey(publicName string, configID uint8) (*ECHKey, error) {
	if err := validateECHPublicName(publicName); err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	var contents bytes.Buffer
	contents.WriteByte(configID)
	_ = binary.Write(&contents, binary.BigEndian, uint16(0x0020)) // DHKEM(X25519, HKDF-SHA256)
	_ = binary.Write(&contents, binary.BigEndian, uint16(len(pub)))
	contents.Write(pub)
	suites := [][2]uint16{{0x0001, 0x0001}, {0x0001, 0x0003}} // HKDF-SHA256 + AES-128-GCM / ChaCha20Poly1305
	_ = binary.Write(&contents, binary.BigEndian, uint16(len(suites)*4))
	for _, s := range suites {
		_ = binary.Write(&contents, binary.BigEndian, s[0])
		_ = binary.Write(&contents, binary.BigEndian, s[1])
	}
	contents.WriteByte(uint8(len(publicName))) // maximum_name_length
	contents.WriteByte(uint8(len(publicName)))
	contents.WriteString(publicName)
	_ = binary.Write(&contents, binary.BigEndian, uint16(0)) // extensions
	var cfg bytes.Buffer
	_ = binary.Write(&cfg, binary.BigEndian, uint16(0xfe0d))
	_ = binary.Write(&cfg, binary.BigEndian, uint16(contents.Len()))
	cfg.Write(contents.Bytes())
	config := cfg.Bytes()
	list := make([]byte, 2, 2+len(config))
	binary.BigEndian.PutUint16(list, uint16(len(config)))
	list = append(list, config...)
	return &ECHKey{
		ConfigID: configID, PublicName: publicName, CreatedAt: time.Now(),
		Config: config, ConfigList: list,
		key: tls.EncryptedClientHelloKey{Config: config, PrivateKey: priv.Bytes(), SendAsRetry: true},
	}, nil
}

func validateECHPublicName(name string) error {
	if name == "" || len(name) > 255 || strings.ContainsAny(name, " /_*:") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return fmt.Errorf("vayu: invalid ECH public name %q", name)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("vayu: invalid ECH public name %q", name)
		}
	}
	return nil
}

// ECHKeyRing holds current + previous ECH keys for rotation: clients
// with a cached DNS record keep working against the previous key
// during the grace window, new clients get the current config list.
type ECHKeyRing struct {
	mu       sync.RWMutex
	keys     []*ECHKey // newest first
	maxKeys  int
	nextID   uint8
	rotation time.Duration
}

// NewECHKeyRing creates a ring with one fresh key. maxKeys bounds
// retained previous keys (default 3, minimum 1).
func NewECHKeyRing(publicName string, maxKeys int) (*ECHKeyRing, error) {
	if maxKeys <= 0 {
		maxKeys = 3
	}
	r := &ECHKeyRing{maxKeys: maxKeys, nextID: 1}
	if _, err := r.Rotate(publicName); err != nil {
		return nil, err
	}
	return r, nil
}

// Rotate generates a new current key, retaining previous keys up to
// the ring bound (oldest dropped). Publish DNSHTTPSRecord after each
// rotation; keep the old record resolvable for at least its TTL.
func (r *ECHKeyRing) Rotate(publicName string) (*ECHKey, error) {
	r.mu.Lock()
	id := r.nextID
	r.nextID++
	r.mu.Unlock()
	k, err := GenerateECHKey(publicName, id)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.keys = append([]*ECHKey{k}, r.keys...)
	if len(r.keys) > r.maxKeys {
		r.keys = r.keys[:r.maxKeys]
	}
	r.mu.Unlock()
	return k, nil
}

// Current returns the newest key (nil if ring empty).
func (r *ECHKeyRing) Current() *ECHKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.keys) == 0 {
		return nil
	}
	return r.keys[0]
}

// Keys returns all retained keys for tls.Config (newest first, all
// marked SendAsRetry so rejected clients learn the current config).
func (r *ECHKeyRing) Keys() []tls.EncryptedClientHelloKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]tls.EncryptedClientHelloKey, len(r.keys))
	for i, k := range r.keys {
		out[i] = k.key
	}
	return out
}

// ConfigList is the ECHConfigList to publish (current key only).
func (r *ECHKeyRing) ConfigList() []byte {
	if k := r.Current(); k != nil {
		return append([]byte(nil), k.ConfigList...)
	}
	return nil
}

// DNSHTTPSRecord renders an RFC 9460 HTTPS record carrying the current
// ECH config list in ech=. alpn defaults to "h2,h3". This is a
// publication helper only; actually updating DNS is the operator's
// (or a DNS provider integration's) job.
func (r *ECHKeyRing) DNSHTTPSRecord(name string, ttl int, alpn string) (string, error) {
	k := r.Current()
	if k == nil {
		return "", errors.New("vayu: ECH key ring empty")
	}
	if name == "" {
		name = k.PublicName
	}
	if ttl <= 0 {
		ttl = 300
	}
	if alpn == "" {
		alpn = "h2,h3"
	}
	return fmt.Sprintf("%s. %d IN HTTPS 1 . alpn=%q ech=%q",
		strings.TrimSuffix(name, "."), ttl, alpn,
		base64.StdEncoding.EncodeToString(k.ConfigList)), nil
}

// StartRotation rotates every interval until ctx is done. Errors are
// reported to onErr (may be nil) and rotation continues.
func (r *ECHKeyRing) StartRotation(ctx context.Context, publicName string, interval time.Duration, onErr func(error)) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	go func() {
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := r.Rotate(publicName); err != nil && onErr != nil {
					onErr(err)
				}
			}
		}
	}()
}

// ---------------------------------------------------------------------------
// Managed OCSP stapling
// ---------------------------------------------------------------------------

// OCSPFetcher fetches a DER OCSP response for leaf (issued by issuer).
// It returns the staple and the time after which it must not be served
// (nextUpdate). Implementations must verify the response (signature,
// status good, cert match) before returning it — the stapler trusts
// the fetcher's verdict and only enforces freshness.
type OCSPFetcher interface {
	FetchOCSP(ctx context.Context, leaf, issuer *x509.Certificate) (staple []byte, nextUpdate time.Time, err error)
}

// OCSPFetcherFunc adapts a function to OCSPFetcher (tests, custom
// egress planes).
type OCSPFetcherFunc func(ctx context.Context, leaf, issuer *x509.Certificate) ([]byte, time.Time, error)

func (f OCSPFetcherFunc) FetchOCSP(ctx context.Context, leaf, issuer *x509.Certificate) ([]byte, time.Time, error) {
	return f(ctx, leaf, issuer)
}

// OCSPStapler keeps a fresh OCSP staple for one certificate and serves
// it via GetCertificate. Refresh happens in the background at 2/3 of
// the staple's lifetime (or RefreshInterval, whichever is sooner);
// failures keep serving the last good staple until its nextUpdate,
// after which the staple is dropped rather than served stale
// (must-staple clients then fail closed, which is the point).
type OCSPStapler struct {
	cert    tls.Certificate
	leaf    *x509.Certificate
	issuer  *x509.Certificate
	fetcher OCSPFetcher

	RefreshInterval time.Duration // cap on refresh cadence (default 1h)
	OnRefresh       func(err error)

	mu         sync.RWMutex
	staple     []byte
	nextUpdate time.Time
	fetchedAt  time.Time
}

// OCSPStaplerOption configures an OCSPStapler.
type OCSPStaplerOption func(*OCSPStapler)

// WithOCSPRefreshInterval caps how long a staple is trusted without a
// refresh attempt.
func WithOCSPRefreshInterval(d time.Duration) OCSPStaplerOption {
	return func(s *OCSPStapler) { s.RefreshInterval = d }
}

// NewOCSPStapler builds a stapler for cert. issuer is required for the
// default HTTP fetcher's verification; a custom fetcher may ignore it.
// If fetcher is nil, HTTPOCSPFetcher is used.
func NewOCSPStapler(cert tls.Certificate, issuer *x509.Certificate, fetcher OCSPFetcher, opts ...OCSPStaplerOption) (*OCSPStapler, error) {
	if len(cert.Certificate) == 0 {
		return nil, errors.New("vayu: OCSP stapler needs a certificate chain")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, err
		}
	}
	if fetcher == nil {
		if issuer == nil {
			return nil, errors.New("vayu: OCSP stapler needs issuer certificate for the default fetcher")
		}
		fetcher = &HTTPOCSPFetcher{}
	}
	s := &OCSPStapler{cert: cert, leaf: leaf, issuer: issuer, fetcher: fetcher, RefreshInterval: time.Hour}
	for _, o := range opts {
		o(s)
	}
	return s, nil
}

// Refresh fetches a new staple now. On error the previous staple is
// retained (until its nextUpdate).
func (s *OCSPStapler) Refresh(ctx context.Context) error {
	staple, next, err := s.fetcher.FetchOCSP(ctx, s.leaf, s.issuer)
	if s.OnRefresh != nil {
		s.OnRefresh(err)
	}
	if err != nil {
		return err
	}
	if len(staple) == 0 || next.IsZero() || !next.After(time.Now()) {
		return errors.New("vayu: OCSP fetcher returned empty or already-expired staple")
	}
	s.mu.Lock()
	s.staple, s.nextUpdate, s.fetchedAt = staple, next, time.Now()
	s.mu.Unlock()
	return nil
}

// Staple returns the current staple, or nil if none/expired.
func (s *OCSPStapler) Staple() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.staple) == 0 || !s.nextUpdate.After(time.Now()) {
		return nil
	}
	return append([]byte(nil), s.staple...)
}

// NextRefresh is when the background loop should next fetch.
func (s *OCSPStapler) nextRefreshDelay() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.staple) == 0 {
		return time.Minute // retry soon after failure
	}
	lifetime := s.nextUpdate.Sub(s.fetchedAt)
	delay := time.Until(s.fetchedAt.Add(lifetime * 2 / 3))
	if s.RefreshInterval > 0 && delay > s.RefreshInterval {
		delay = s.RefreshInterval
	}
	if delay < time.Second {
		delay = time.Second
	}
	return delay
}

// Start runs the refresh loop until ctx is done (initial fetch
// included). Run it in its own goroutine or let it spawn one: Start
// itself blocks, so call `go stapler.Start(ctx)`.
func (s *OCSPStapler) Start(ctx context.Context) {
	_ = s.Refresh(ctx)
	for {
		timer := time.NewTimer(s.nextRefreshDelay())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			_ = s.Refresh(ctx)
		}
	}
}

// Certificate returns the managed cert with the current staple set.
func (s *OCSPStapler) Certificate() tls.Certificate {
	cert := s.cert
	cert.OCSPStaple = s.Staple()
	return cert
}

// WrapGetCertificate returns a GetCertificate that serves the stapled
// cert, delegating to next (or static certs) only for SNI names the
// managed cert does not cover. With next==nil and no static certs the
// managed cert is always served.
func (s *OCSPStapler) WrapGetCertificate(next func(*tls.ClientHelloInfo) (*tls.Certificate, error), static []tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello == nil || hello.ServerName == "" || s.leaf.VerifyHostname(hello.ServerName) == nil {
			cert := s.Certificate()
			return &cert, nil
		}
		if next != nil {
			return next(hello)
		}
		for i := range static {
			if static[i].Leaf != nil && static[i].Leaf.VerifyHostname(hello.ServerName) == nil {
				return &static[i], nil
			}
		}
		cert := s.Certificate()
		return &cert, nil
	}
}

// HTTPOCSPFetcher is the default fetcher: a plain HTTP POST of an OCSP
// request to the leaf's AIA OCSP responder (OCSP is unauthenticated by
// design; the response signature is what is verified). Hand-rolled
// ASN.1 because golang.org/x/crypto/ocsp is not stdlib and Vayu is
// zero-dependency. Live-CA behaviour is unproven in tests (fake
// fetcher + local responder fixture only).
type HTTPOCSPFetcher struct {
	Client  *http.Client  // explicit client bypasses egress pinning (documented)
	URL     string        // override responder URL (default leaf.OCSPServer[0])
	Timeout time.Duration // default 10s
	// Egress policy for the default fetcher: the responder URL comes
	// from the certificate (AIA), i.e. attacker-influenced, so it goes
	// through the egress plane (deny-private, pinned IP, host-bound).
	// Nil = deny-private bound to the responder host.
	Egress *EgressPolicy
}

// OCSP ASN.1 structures (RFC 6960), minimal subset.
type ocspCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	KeyHash       []byte
	SerialNumber  *big.Int
}
type ocspRequestEntry struct {
	Cert ocspCertID
}
type ocspTBSRequest struct {
	RequestList []ocspRequestEntry
}
type ocspRequest struct {
	TBSRequest ocspTBSRequest
}
type ocspResponseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}
type ocspResponse struct {
	Status        asn1.Enumerated
	ResponseBytes ocspResponseBytes `asn1:"explicit,tag:0,optional"`
}
type ocspSingleResponse struct {
	CertID     ocspCertID
	Status     asn1.RawValue
	ThisUpdate time.Time
	NextUpdate time.Time `asn1:"explicit,tag:0,optional"`
}
type ocspTBSResponse struct {
	Version    int           `asn1:"explicit,tag:0,default:0,optional"`
	Responder  asn1.RawValue // byName [1] or byKey [2]
	ProducedAt time.Time
	Responses  []ocspSingleResponse
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}
type ocspBasicResponse struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certs              []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

var oidOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
var oidSHA1 = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}

// issuerKeyHash is the OCSP issuerKeyHash: SHA-1 of the issuer public
// key BIT STRING contents (excluding tag/length/unused-bits byte).
func issuerKeyHash(issuer *x509.Certificate) [20]byte {
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return sha1.Sum(nil)
	}
	return sha1.Sum(spki.SubjectPublicKey.RightAlign())
}

// BuildOCSPRequest builds a DER OCSP request for leaf/issuer
// (SHA-1 certID, as responders universally accept).
func BuildOCSPRequest(leaf, issuer *x509.Certificate) ([]byte, error) {
	if leaf == nil || issuer == nil {
		return nil, errors.New("vayu: OCSP request needs leaf and issuer")
	}
	nameHash := sha1.Sum(issuer.RawSubject)
	keyHash := issuerKeyHash(issuer)
	req := ocspRequest{TBSRequest: ocspTBSRequest{RequestList: []ocspRequestEntry{{Cert: ocspCertID{
		HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.RawValue{Tag: 5}},
		NameHash:      nameHash[:],
		KeyHash:       keyHash[:],
		SerialNumber:  leaf.SerialNumber,
	}}}}}
	return asn1.Marshal(req)
}

// FetchOCSP implements OCSPFetcher with response verification:
// status successful, basic response type, signature by issuer or by a
// delegated responder cert (issued by issuer, OCSP-signing EKU),
// single response matching leaf serial + issuer hashes, status good,
// thisUpdate/nextUpdate sane.
func (f *HTTPOCSPFetcher) FetchOCSP(ctx context.Context, leaf, issuer *x509.Certificate) ([]byte, time.Time, error) {
	if leaf == nil || issuer == nil {
		return nil, time.Time{}, errors.New("vayu: OCSP fetch needs leaf and issuer")
	}
	responder := f.URL
	if responder == "" {
		if len(leaf.OCSPServer) == 0 {
			return nil, time.Time{}, errors.New("vayu: leaf has no OCSP responder in AIA")
		}
		responder = leaf.OCSPServer[0]
	}
	u, err := url.Parse(responder)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, time.Time{}, fmt.Errorf("vayu: invalid OCSP responder URL %q", responder)
	}
	der, err := BuildOCSPRequest(leaf, issuer)
	if err != nil {
		return nil, time.Time{}, err
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if f.Client == nil {
		policy := EgressPolicy{AllowedHosts: []string{u.Host}, MaxBytes: 1 << 20, Timeout: timeout}
		if f.Egress != nil {
			policy = *f.Egress
		}
		resp, err := Fetch(ctx, policy, FetchReq{
			Method: http.MethodPost, URL: responder, Body: der,
			Headers: map[string]string{"Content-Type": "application/ocsp-request", "Accept": "application/ocsp-response"},
		})
		if err != nil {
			return nil, time.Time{}, err
		}
		if resp.Status != http.StatusOK {
			return nil, time.Time{}, fmt.Errorf("vayu: OCSP responder HTTP %d", resp.Status)
		}
		next, err := VerifyOCSPResponse(resp.Body, leaf, issuer, time.Now())
		return resp.Body, next, err
	}
	client := f.Client
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, responder, bytes.NewReader(der))
	if err != nil {
		return nil, time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	resp, err := client.Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("vayu: OCSP responder HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, time.Time{}, err
	}
	next, err := VerifyOCSPResponse(body, leaf, issuer, time.Now())
	return body, next, err
}

// VerifyOCSPResponse verifies a DER OCSP response for leaf/issuer and
// returns nextUpdate. Exported for tests and custom fetchers.
func VerifyOCSPResponse(der []byte, leaf, issuer *x509.Certificate, now time.Time) (time.Time, error) {
	var resp ocspResponse
	rest, err := asn1.Unmarshal(der, &resp)
	if err != nil || len(rest) != 0 {
		return time.Time{}, fmt.Errorf("vayu: malformed OCSP response: %v", err)
	}
	if resp.Status != 0 {
		return time.Time{}, fmt.Errorf("vayu: OCSP response status %d (not successful)", resp.Status)
	}
	if !resp.ResponseBytes.ResponseType.Equal(oidOCSPBasic) {
		return time.Time{}, errors.New("vayu: OCSP response is not id-pkix-ocsp-basic")
	}
	var basic ocspBasicResponse
	if _, err := asn1.Unmarshal(resp.ResponseBytes.Response, &basic); err != nil {
		return time.Time{}, fmt.Errorf("vayu: malformed basic OCSP response: %w", err)
	}
	// Signature: by issuer directly, or by a delegated responder cert
	// embedded in the response and issued by issuer with OCSP EKU.
	signer := issuer
	verified := checkOCSPSignature(signer, basic) == nil
	if !verified {
		for _, raw := range basic.Certs {
			cert, err := x509.ParseCertificate(raw.FullBytes)
			if err != nil {
				continue
			}
			if cert.CheckSignatureFrom(issuer) != nil || !hasExtKeyUsage(cert, x509.ExtKeyUsageOCSPSigning) {
				continue
			}
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				continue
			}
			if checkOCSPSignature(cert, basic) == nil {
				verified = true
				break
			}
		}
	}
	if !verified {
		return time.Time{}, errors.New("vayu: OCSP response signature does not verify")
	}
	var tbs ocspTBSResponse
	if _, err := asn1.Unmarshal(basic.TBSResponseData.FullBytes, &tbs); err != nil {
		return time.Time{}, fmt.Errorf("vayu: malformed OCSP tbsResponseData: %w", err)
	}
	nameHash := sha1.Sum(issuer.RawSubject)
	keyHash := issuerKeyHash(issuer)
	for _, single := range tbs.Responses {
		if single.CertID.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
			continue
		}
		if !bytes.Equal(single.CertID.NameHash, nameHash[:]) || !bytes.Equal(single.CertID.KeyHash, keyHash[:]) {
			return time.Time{}, errors.New("vayu: OCSP response issuer hashes do not match")
		}
		// CertStatus good is [0] IMPLICIT NULL.
		if single.Status.Class != 2 || single.Status.Tag != 0 {
			return time.Time{}, errors.New("vayu: OCSP status is not good (revoked or unknown)")
		}
		if single.ThisUpdate.After(now.Add(5 * time.Minute)) {
			return time.Time{}, errors.New("vayu: OCSP thisUpdate is in the future")
		}
		next := single.NextUpdate
		if next.IsZero() {
			// RFC 6960: no nextUpdate = status may change at any
			// time; cap trust at 24h rather than forever.
			next = single.ThisUpdate.Add(24 * time.Hour)
		}
		if !next.After(now) {
			return time.Time{}, errors.New("vayu: OCSP response already expired")
		}
		return next, nil
	}
	return time.Time{}, errors.New("vayu: OCSP response has no entry for this certificate")
}

func checkOCSPSignature(signer *x509.Certificate, basic ocspBasicResponse) error {
	algo, err := signatureAlgorithmFromOID(basic.SignatureAlgorithm.Algorithm)
	if err != nil {
		return err
	}
	return signer.CheckSignature(algo, basic.TBSResponseData.FullBytes, basic.Signature.RightAlign())
}

func signatureAlgorithmFromOID(oid asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	switch {
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}):
		return x509.SHA256WithRSA, nil
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}):
		return x509.SHA384WithRSA, nil
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}):
		return x509.SHA512WithRSA, nil
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}):
		return x509.ECDSAWithSHA256, nil
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}):
		return x509.ECDSAWithSHA384, nil
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}):
		return x509.ECDSAWithSHA512, nil
	case oid.Equal(asn1.ObjectIdentifier{1, 3, 101, 112}):
		return x509.PureEd25519, nil
	}
	return x509.UnknownSignatureAlgorithm, fmt.Errorf("vayu: unsupported OCSP signature algorithm %v", oid)
}

func hasExtKeyUsage(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range cert.ExtKeyUsage {
		if u == want || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// SPIFFE SVID verification + mTLS profile
// ---------------------------------------------------------------------------

// SPIFFEID is a parsed spiffe://trust-domain/path identity.
type SPIFFEID struct {
	TrustDomain string
	Path        string // "/workload/..." (never empty for a workload SVID)
}

func (id SPIFFEID) String() string { return "spiffe://" + id.TrustDomain + id.Path }

// ParseSPIFFEID parses and validates a SPIFFE ID (no userinfo, port,
// query, fragment, dot segments, or uppercase trust domain).
func ParseSPIFFEID(raw string) (SPIFFEID, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return SPIFFEID{}, errors.New("vayu: SPIFFE ID empty or too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "spiffe" || u.Host == "" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
		return SPIFFEID{}, fmt.Errorf("vayu: invalid SPIFFE ID %q", raw)
	}
	td := u.Host
	if td != strings.ToLower(td) || strings.ContainsAny(td, "_ ") {
		return SPIFFEID{}, fmt.Errorf("vayu: invalid SPIFFE trust domain %q", td)
	}
	for _, label := range strings.Split(td, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return SPIFFEID{}, fmt.Errorf("vayu: invalid SPIFFE trust domain %q", td)
		}
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return SPIFFEID{}, errors.New("vayu: SPIFFE ID has no workload path")
	}
	for _, seg := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return SPIFFEID{}, fmt.Errorf("vayu: invalid SPIFFE ID path %q", path)
		}
	}
	return SPIFFEID{TrustDomain: td, Path: path}, nil
}

// SVIDVerifier verifies X.509-SVIDs against a trust-domain allowlist.
// Chain verification itself is done by crypto/tls against ClientCAs;
// this checks identity shape: exactly one SPIFFE URI SAN, allowlisted
// trust domain, leaf (non-CA), clientAuth EKU, validity window.
type SVIDVerifier struct {
	TrustDomains []string // allowlist, exact match
	// AllowedPaths, if non-empty, restricts workload paths by prefix
	// (e.g. "/ns/prod/"). Empty = any path in an allowlisted domain.
	AllowedPaths []string
	Now          func() time.Time
}

// VerifyCertificate checks one leaf certificate as an SVID.
func (v *SVIDVerifier) VerifyCertificate(cert *x509.Certificate) (SPIFFEID, error) {
	if v == nil || len(v.TrustDomains) == 0 {
		return SPIFFEID{}, errors.New("vayu: SVID verifier has no trust-domain allowlist (fail closed)")
	}
	if cert == nil {
		return SPIFFEID{}, errors.New("vayu: no client certificate")
	}
	if cert.IsCA {
		return SPIFFEID{}, errors.New("vayu: SVID leaf must not be a CA certificate")
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return SPIFFEID{}, errors.New("vayu: SVID outside validity window")
	}
	if len(cert.ExtKeyUsage) > 0 && !hasExtKeyUsage(cert, x509.ExtKeyUsageClientAuth) {
		return SPIFFEID{}, errors.New("vayu: SVID lacks clientAuth EKU")
	}
	var ids []SPIFFEID
	for _, uri := range cert.URIs {
		if uri.Scheme == "spiffe" {
			id, err := ParseSPIFFEID(uri.String())
			if err != nil {
				return SPIFFEID{}, err
			}
			ids = append(ids, id)
		}
	}
	if len(ids) != 1 {
		return SPIFFEID{}, fmt.Errorf("vayu: SVID must carry exactly one SPIFFE URI SAN, found %d", len(ids))
	}
	id := ids[0]
	allowed := false
	for _, td := range v.TrustDomains {
		if id.TrustDomain == td {
			allowed = true
		}
	}
	if !allowed {
		return SPIFFEID{}, fmt.Errorf("vayu: SPIFFE trust domain %q not allowlisted", id.TrustDomain)
	}
	if len(v.AllowedPaths) > 0 {
		ok := false
		for _, prefix := range v.AllowedPaths {
			if strings.HasPrefix(id.Path, prefix) {
				ok = true
			}
		}
		if !ok {
			return SPIFFEID{}, fmt.Errorf("vayu: SPIFFE path %q not allowed", id.Path)
		}
	}
	return id, nil
}

// VerifyConnectionState checks the peer leaf in a TLS connection state.
func (v *SVIDVerifier) VerifyConnectionState(state tls.ConnectionState) (SPIFFEID, error) {
	if len(state.PeerCertificates) == 0 {
		return SPIFFEID{}, errors.New("vayu: no peer certificate (mTLS required)")
	}
	return v.VerifyCertificate(state.PeerCertificates[0])
}

// WithSPIFFEMTLS configures RequireAndVerifyClientCert + SVID identity
// checks on a profile. The check runs in VerifyConnection (every
// connection, including resumed — session tickets are disabled by
// TLSConfig when this hook is present) and VerifyPeerCertificate.
func WithSPIFFEMTLS(v *SVIDVerifier, clientCAs *x509.CertPool) SecurityProfileOption {
	return func(p *SecurityProfile) error {
		if v == nil || len(v.TrustDomains) == 0 {
			return errors.New("vayu: WithSPIFFEMTLS needs a verifier with trust domains")
		}
		if clientCAs == nil {
			return errors.New("vayu: WithSPIFFEMTLS needs a client CA pool")
		}
		p.ClientAuth = tls.RequireAndVerifyClientCert
		p.ClientCAs = clientCAs
		p.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("vayu: no client certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			_, err = v.VerifyCertificate(leaf)
			return err
		}
		p.verifyConnection = func(state tls.ConnectionState) error {
			_, err := v.VerifyConnectionState(state)
			return err
		}
		return nil
	}
}

// SPIFFEIDFromCtx extracts the verified workload identity from a
// request context's TLS state (re-verifying shape against v; pass the
// same verifier used on the listener).
func SPIFFEIDFromCtx(c Ctx, v *SVIDVerifier) (SPIFFEID, error) {
	if c == nil || c.TLSState() == nil {
		return SPIFFEID{}, errors.New("vayu: request has no TLS state")
	}
	return v.VerifyConnectionState(*c.TLSState())
}

// ---------------------------------------------------------------------------
// Per-route 0-RTT replay-safe policy
// ---------------------------------------------------------------------------

// replaySafeRoutes marks routes whose handler is idempotent and has no
// auth dependence, so 0-RTT early data may be served. A registry (not
// a Route field) keeps this worker's scope disjoint; routes live for
// the app's lifetime, so entries are never reclaimed — bounded by the
// route count. Unmarked routes: early data gets 425 Too Early.
var replaySafeRoutes sync.Map // *Route -> bool

// ReplaySafe marks the route safe to serve from 0-RTT early data:
// idempotent AND independent of authentication/authorization state.
// Marking a route that mutates state or checks credentials is a
// replay vulnerability; the early-data gate additionally refuses any
// early request carrying an Authorization header even on marked
// routes.
func (r *Route) ReplaySafe() *Route {
	if r != nil {
		replaySafeRoutes.Store(r, true)
	}
	return r
}

// IsReplaySafe reports whether the route is marked replay-safe.
func (r *Route) IsReplaySafe() bool {
	if r == nil {
		return false
	}
	v, ok := replaySafeRoutes.Load(r)
	return ok && v.(bool)
}

// earlyDataAllowed is the per-route 0-RTT gate used by HTTP/3 early
// dispatch: only a marked route, with no Authorization header, may be
// served from replayable early data. Everything else gets 425 and the
// client retries after the handshake (RFC 8470).
func (a *App) earlyDataAllowed(method, authority, path string, headers [][2]string) bool {
	for _, h := range headers {
		if strings.EqualFold(h[0], "authorization") && h[1] != "" {
			return false
		}
	}
	rt := a.routeFor(method, authority, path)
	return rt != nil && rt.IsReplaySafe()
}

// EarlyDataGuard is middleware for transports that surface early data
// via the Early-Data header (RFC 8470, e.g. behind a TLS-terminating
// proxy): requests with `Early-Data: 1` on routes not marked
// ReplaySafe, or carrying Authorization, get 425. HTTP/3 native 0-RTT
// is gated earlier, in the H3 dispatch itself.
func EarlyDataGuard() Middleware {
	return func(next Handler) Handler {
		return func(c Ctx) error {
			if c.Get("Early-Data") == "1" {
				cc, ok := c.(*ctx)
				if !ok || cc.route == nil || !cc.route.IsReplaySafe() || c.Get("Authorization") != "" {
					return Err(425, "too early: retry after handshake")
				}
			}
			return next(c)
		}
	}
}

// channelBindingDigest is shared with proof.go.
func channelBindingDigest(binding []byte) []byte {
	sum := sha256.Sum256(binding)
	return sum[:]
}
