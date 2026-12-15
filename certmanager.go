package vayu

import (
	"crypto/tls"
	"crypto/x509"
	"sync"
	"time"
)

// CertManager holds the current TLS certificate and renews it before
// expiry (ACME auto-renewal loop). Use TLSConfig() with StartTLSConfig;
// GetCertificate always returns the freshest cert without restarting.

type CertManager struct {
	mu      sync.RWMutex
	cert    tls.Certificate
	leaf    *x509.Certificate
	obtain  func() (tls.Certificate, error)
	renewIn time.Duration // renew when less than this remains
	stop    chan struct{}
	OnRenew func(cert tls.Certificate, err error)
}

// NewCertManager creates a manager. obtain fetches a fresh certificate
// (e.g. wrapping app.ObtainCertificate). renewBefore defaults to 30d.
func NewCertManager(initial tls.Certificate, obtain func() (tls.Certificate, error), renewBefore ...time.Duration) *CertManager {
	cm := &CertManager{cert: initial, obtain: obtain, renewIn: 30 * 24 * time.Hour,
		stop: make(chan struct{})}
	if len(renewBefore) > 0 {
		cm.renewIn = renewBefore[0]
	}
	cm.parseLeaf()
	return cm
}

func (cm *CertManager) parseLeaf() {
	if len(cm.cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cm.cert.Certificate[0]); err == nil {
			cm.leaf = leaf
		}
	}
}

// Certificate returns the current certificate.
func (cm *CertManager) Certificate() tls.Certificate {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.cert
}

// ExpiresAt returns the current leaf expiry (zero if unknown).
func (cm *CertManager) ExpiresAt() time.Time {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.leaf == nil {
		return time.Time{}
	}
	return cm.leaf.NotAfter
}

// NeedsRenewal reports whether renewal is due.
func (cm *CertManager) NeedsRenewal(now time.Time) bool {
	exp := cm.ExpiresAt()
	if exp.IsZero() {
		return true
	}
	return now.Add(cm.renewIn).After(exp)
}

// RenewNow forces a renewal attempt.
func (cm *CertManager) RenewNow() error {
	cert, err := cm.obtain()
	if cm.OnRenew != nil {
		cm.OnRenew(cert, err)
	}
	if err != nil {
		return err
	}
	cm.mu.Lock()
	cm.cert = cert
	cm.parseLeaf()
	cm.mu.Unlock()
	return nil
}

// StartRenewalLoop checks every interval and renews when due.
// Returns a stop function.
func (cm *CertManager) StartRenewalLoop(interval time.Duration) func() {
	if interval <= 0 {
		interval = time.Hour
	}
	go func() {
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-cm.stop:
				return
			case now := <-tick.C:
				if cm.NeedsRenewal(now) {
					_ = cm.RenewNow()
				}
			}
		}
	}()
	return func() { close(cm.stop) }
}

// TLSConfig returns a tls.Config serving the managed certificate
// (ALPN h2 + http/1.1, TLS 1.2+).
func (cm *CertManager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := cm.Certificate()
			return &cert, nil
		},
	}
}
