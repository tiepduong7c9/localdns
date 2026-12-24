// Package names validates and normalises DNS names used by localdns.
//
// Names are stored lowercase and without the suffix ("test-vm1", not
// "test-vm1.lan"). Each label follows RFC 1123: [a-z0-9-], 1–63 chars, no
// leading or trailing '-'. The full name including the suffix is at most 253
// chars.
package names

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxLabel is the maximum length of one DNS label.
	MaxLabel = 63
	// MaxFQDN is the maximum length of a full name, without the trailing dot.
	MaxFQDN = 253
)

// ErrInvalid is returned (wrapped) for names that cannot be used.
var ErrInvalid = errors.New("invalid name")

var reserved = map[string]bool{
	"localhost": true,
	"localdns":  true,
}

func isLabelChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
}

// ValidLabel reports whether l is a valid lowercase DNS label.
func ValidLabel(l string) error {
	switch {
	case l == "":
		return fmt.Errorf("%w: empty label", ErrInvalid)
	case len(l) > MaxLabel:
		return fmt.Errorf("%w: label %q is longer than %d characters", ErrInvalid, l, MaxLabel)
	case l[0] == '-' || l[len(l)-1] == '-':
		return fmt.Errorf("%w: label %q must not start or end with '-'", ErrInvalid, l)
	}
	for i := 0; i < len(l); i++ {
		if !isLabelChar(l[i]) {
			return fmt.Errorf("%w: invalid character %q in %q (allowed: a-z, 0-9, '-')", ErrInvalid, l[i], l)
		}
	}
	return nil
}

// ValidSuffix checks a DNS suffix such as "lan" or "home.arpa".
func ValidSuffix(suffix string) error {
	if suffix == "" {
		return fmt.Errorf("%w: empty suffix", ErrInvalid)
	}
	for _, l := range strings.Split(suffix, ".") {
		if err := ValidLabel(l); err != nil {
			return err
		}
	}
	return nil
}

// Canonical turns user input into the stored form of a name: lowercase,
// trailing dot and one trailing ".<suffix>" removed. It rejects invalid and
// reserved names. multiLabel allows names such as "media.plex" (manual names);
// node names are always a single label.
func Canonical(input, suffix string, multiLabel bool) (string, error) {
	n := strings.ToLower(strings.TrimSpace(input))
	n = strings.TrimSuffix(n, ".")
	if suffix != "" {
		n = strings.TrimSuffix(n, "."+suffix)
	}
	switch {
	case n == "":
		return "", fmt.Errorf("%w: empty name", ErrInvalid)
	case reserved[n]:
		return "", fmt.Errorf("%w: %q is reserved", ErrInvalid, n)
	case suffix != "" && (n == suffix || strings.HasSuffix(n, "."+suffix)):
		return "", fmt.Errorf("%w: %q ends with the suffix %q", ErrInvalid, n, suffix)
	}
	labels := strings.Split(n, ".")
	if len(labels) > 1 && !multiLabel {
		return "", fmt.Errorf("%w: %q must be a single label (no dots)", ErrInvalid, n)
	}
	for _, l := range labels {
		if err := ValidLabel(l); err != nil {
			return "", err
		}
	}
	if fq := len(n) + 1 + len(suffix); fq > MaxFQDN {
		return "", fmt.Errorf("%w: %q is too long (%d > %d characters with suffix)", ErrInvalid, n, fq, MaxFQDN)
	}
	return n, nil
}

// NormalizeHostname turns an OS hostname into a single DNS label:
// lowercase, domain part removed ("Tieps-MacBook-Pro.local" →
// "tieps-macbook-pro"), '_' and spaces become '-', apostrophes and other
// invalid characters are dropped, repeated '-' collapsed and trimmed.
// It returns "" if nothing usable is left.
func NormalizeHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i >= 0 {
		h = h[:i]
	}
	var b strings.Builder
	lastDash := false
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case r == '-' || r == '_' || r == ' ':
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		default:
			// Apostrophes ("Tiep's Mac" → "tieps-mac"), unicode and
			// other invalid characters are dropped.
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > MaxLabel {
		s = strings.TrimRight(s[:MaxLabel], "-")
	}
	if reserved[s] {
		return ""
	}
	return s
}

// WithNumber returns base with a "-n" suffix, shortening base if needed so
// the label stays within MaxLabel ("test-vm1", 2 → "test-vm1-2").
func WithNumber(base string, n int) string {
	s := fmt.Sprintf("-%d", n)
	if len(base)+len(s) > MaxLabel {
		base = strings.TrimRight(base[:MaxLabel-len(s)], "-")
	}
	return base + s
}
