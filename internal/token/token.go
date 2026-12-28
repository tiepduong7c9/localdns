// Package token creates and parses localdns tokens.
//
// Format: <prefix>-<secret>[-<fingerprint>], both parts lowercase base32
// without padding. The secret is 32 random bytes. Join and admin tokens carry
// the first 16 bytes of SHA-256 of the server certificate, so a client that
// holds the token can pin the server's self-signed certificate. Node keys
// carry no fingerprint.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

// Token prefixes (the trailing digit is the format version).
const (
	Join  = "ldj1"
	Admin = "lda1"
	Node  = "ldn1"
)

const (
	secretLen = 32
	// FingerprintLen is the length of a certificate fingerprint in bytes.
	FingerprintLen = 16
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// Token is a parsed token.
type Token struct {
	Prefix      string
	Secret      []byte
	Fingerprint []byte // nil for node keys
}

// New creates a token with a fresh random secret.
func New(prefix string, fp []byte) Token {
	s := make([]byte, secretLen)
	if _, err := rand.Read(s); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return Token{Prefix: prefix, Secret: s, Fingerprint: fp}
}

func encode(b []byte) string { return strings.ToLower(enc.EncodeToString(b)) }

func decode(s string) ([]byte, error) { return enc.DecodeString(strings.ToUpper(s)) }

// String returns the text form of the token.
func (t Token) String() string {
	s := t.Prefix + "-" + encode(t.Secret)
	if t.Fingerprint != nil {
		s += "-" + encode(t.Fingerprint)
	}
	return s
}

// Hash returns SHA-256 of the secret; servers store and compare only hashes.
func (t Token) Hash() [32]byte { return sha256.Sum256(t.Secret) }

// ErrMalformed is returned for tokens that cannot be parsed.
var ErrMalformed = errors.New("malformed token")

// Parse parses a token and checks its prefix. Join and admin tokens must
// carry a fingerprint; node keys must not.
func Parse(s, prefix string) (Token, error) {
	parts := strings.Split(strings.TrimSpace(s), "-")
	if parts[0] != prefix {
		return Token{}, fmt.Errorf("%w: expected a %s… token", ErrMalformed, prefix)
	}
	wantParts := 3
	if prefix == Node {
		wantParts = 2
	}
	if len(parts) != wantParts {
		return Token{}, ErrMalformed
	}
	t := Token{Prefix: prefix}
	var err error
	if t.Secret, err = decode(parts[1]); err != nil || len(t.Secret) != secretLen {
		return Token{}, ErrMalformed
	}
	if wantParts == 3 {
		if t.Fingerprint, err = decode(parts[2]); err != nil || len(t.Fingerprint) != FingerprintLen {
			return Token{}, ErrMalformed
		}
	}
	return t, nil
}

// Fingerprint returns the pin for a DER certificate: the first 16 bytes of its SHA-256.
func Fingerprint(certDER []byte) []byte {
	sum := sha256.Sum256(certDER)
	return sum[:FingerprintLen]
}

// FormatFingerprint renders a fingerprint for display (base32, like in tokens).
func FormatFingerprint(fp []byte) string { return encode(fp) }

// ParseFingerprint parses the text form of a fingerprint (FormatFingerprint).
func ParseFingerprint(s string) ([]byte, error) {
	fp, err := decode(strings.TrimSpace(s))
	if err != nil || len(fp) != FingerprintLen {
		return nil, fmt.Errorf("%w: not a certificate fingerprint", ErrMalformed)
	}
	return fp, nil
}

// HashEqual compares two hashes in constant time.
func HashEqual(a, b [32]byte) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }
