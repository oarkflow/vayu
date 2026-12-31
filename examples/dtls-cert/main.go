// dtls-cert serves CoAP over certificate-authenticated DTLS 1.2
// (TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) with a self-signed P-256
// certificate generated at start-up. The certificate is written to
// $DTLS_CERT_OUT (default ./dtls-cert.pem) so clients can pin it. An
// existing file is never overwritten unless DTLS_CERT_FORCE=1 is set.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"time"

	"github.com/oarkflow/vayu"
)

func main() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	out := os.Getenv("DTLS_CERT_OUT")
	if out == "" {
		out = "dtls-cert.pem"
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if os.Getenv("DTLS_CERT_FORCE") == "1" {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(out, flags, 0o644)
	if err != nil {
		log.Fatalf("writing %s: %v (refusing to overwrite an existing file; set DTLS_CERT_FORCE=1 or DTLS_CERT_OUT to another path)", out, err)
	}
	if _, err := f.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "127.0.0.1:5685"
	}

	app := vayu.New()
	app.CoAP("GET", "/temp", func(c vayu.Ctx) error { return c.SendString("21.5") })
	log.Printf("CoAP over certificate DTLS on %s (cert: %s)", addr, out)
	log.Fatal(app.ServeCoAPDTLSAddr(addr, vayu.DTLSConfig{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}))
}
