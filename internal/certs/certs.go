// Package certs creates the main node's self-signed TLS certificate and
// builds client TLS configs that pin it by fingerprint.
package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tiepduong7c9/localdns/internal/fsutil"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// File names inside the data dir.
const (
	CertFile = "tls.crt"
	KeyFile  = "tls.key"
)

const validity = 10 * 365 * 24 * time.Hour

// LoadOrCreate loads tls.crt/tls.key from dir, creating a new ECDSA P-256
// self-signed certificate if neither exists. It returns the certificate and
// its fingerprint (see token.Fingerprint).
func LoadOrCreate(dir string) (tls.Certificate, []byte, error) {
	certPath, keyPath := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	_, errC := os.Stat(certPath)
	_, errK := os.Stat(keyPath)
	switch {
	case errC == nil && errK == nil:
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("load TLS certificate: %w", err)
		}
		return cert, token.Fingerprint(cert.Certificate[0]), nil
	case errors.Is(errC, os.ErrNotExist) && errors.Is(errK, os.ErrNotExist):
		certPEM, keyPEM, err := Generate(time.Now())
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		if err := fsutil.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
			return tls.Certificate{}, nil, err
		}
		if err := fsutil.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
			return tls.Certificate{}, nil, err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		return cert, token.Fingerprint(cert.Certificate[0]), nil
	default:
		return tls.Certificate{}, nil, fmt.Errorf("only one of %s and %s exists in %s; remove both to create a new certificate (this invalidates all tokens)", CertFile, KeyFile, dir)
	}
}

// Generate returns a new self-signed certificate and key in PEM form.
func Generate(now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localdns server"},
		DNSNames:              []string{"localdns"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// ErrFingerprint is returned when the server's certificate does not match the pin.
var ErrFingerprint = errors.New("server certificate does not match the fingerprint in the token")

// PinnedClientConfig returns a TLS config that accepts only a server whose
// leaf certificate has fingerprint fp. Normal CA and hostname verification is
// replaced by the pin (the certificate is self-signed).
func PinnedClientConfig(fp []byte) *tls.Config {
	want := bytes.Clone(fp)
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // verification is done by VerifyConnection below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || len(want) != token.FingerprintLen ||
				!bytes.Equal(token.Fingerprint(cs.PeerCertificates[0].Raw), want) {
				return ErrFingerprint
			}
			return nil
		},
	}
}

// ErrCertChanged is returned when a trust-on-first-use connection sees a
// different certificate than the first one.
var ErrCertChanged = errors.New("server certificate changed during the join (another server answered?)")

// TOFU is trust on first use for one join exchange: Config accepts the
// first server certificate it sees and from then on only that one. The
// caller authenticates the recorded certificate out of band (the
// join-by-approval code, DESIGN.md §12) before trusting anything it got.
type TOFU struct {
	mu  sync.Mutex
	der []byte
}

// Config returns the client TLS config that records / enforces the certificate.
func (t *TOFU) Config() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // see VerifyConnection; authenticated by the join code
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			der := cs.PeerCertificates[0].Raw
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.der == nil {
				t.der = bytes.Clone(der)
				return nil
			}
			if !bytes.Equal(t.der, der) {
				return ErrCertChanged
			}
			return nil
		},
	}
}

// Cert returns the recorded certificate (DER), nil before the first connection.
func (t *TOFU) Cert() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.der)
}

// ServerConfig returns the server-side TLS config for cert.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
}
