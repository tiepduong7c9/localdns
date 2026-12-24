package token

import (
	"bytes"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	fp := Fingerprint([]byte("fake cert"))
	for _, tc := range []struct {
		prefix string
		fp     []byte
	}{{Join, fp}, {Admin, fp}, {Node, nil}} {
		tok := New(tc.prefix, tc.fp)
		s := tok.String()
		if !strings.HasPrefix(s, tc.prefix+"-") || s != strings.ToLower(s) {
			t.Errorf("String() = %q", s)
		}
		got, err := Parse(s, tc.prefix)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		if !bytes.Equal(got.Secret, tok.Secret) || !bytes.Equal(got.Fingerprint, tok.Fingerprint) {
			t.Errorf("round trip mismatch for %q", s)
		}
		if !HashEqual(got.Hash(), tok.Hash()) {
			t.Error("hash mismatch")
		}
		// Upper case (copied from somewhere) parses too.
		if _, err := Parse(tc.prefix+strings.ToUpper(s[len(tc.prefix):]), tc.prefix); err != nil {
			t.Errorf("upper-case parse: %v", err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	fp := Fingerprint([]byte("x"))
	join := New(Join, fp).String()
	node := New(Node, nil).String()
	bad := []struct{ s, prefix string }{
		{"", Join},
		{join, Admin},             // wrong prefix
		{node, Join},              // wrong prefix
		{join + "-extra", Join},   // too many parts
		{"ldj1-abc-def", Join},    // short secret
		{node + "-" + "aa", Node}, // node keys have no fingerprint
		{"ldj1-!!!!-" + FormatFingerprint(fp), Join},
		{strings.Split(join, "-")[0] + "-" + strings.Split(join, "-")[1], Join}, // missing fingerprint
	}
	for _, b := range bad {
		if _, err := Parse(b.s, b.prefix); err == nil {
			t.Errorf("Parse(%q, %s) succeeded, want error", b.s, b.prefix)
		}
	}
}

func TestDistinctSecrets(t *testing.T) {
	a, b := New(Node, nil), New(Node, nil)
	if HashEqual(a.Hash(), b.Hash()) {
		t.Error("two new tokens have the same secret")
	}
}
