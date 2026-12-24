package names

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeHostname(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Tieps-MacBook-Pro.local", "tieps-macbook-pro"},
		{"test-vm1", "test-vm1"},
		{"TEST-VM1.example.com", "test-vm1"},
		{"Tiep's MacBook Pro", "tieps-macbook-pro"},
		{"Tiep’s MacBook", "tieps-macbook"},
		{"my_host name", "my-host-name"},
		{"--a--b--", "a-b"},
		{"a _ b", "a-b"},
		{"Tiếp-PC", "tip-pc"},
		{"日本語", ""},
		{"", ""},
		{".local", ""},
		{"  spaced  ", "spaced"},
		{"localhost", ""},
		{strings.Repeat("a", 70), strings.Repeat("a", 63)},
		{strings.Repeat("a", 62) + "-b", strings.Repeat("a", 62)},
	}
	for _, tt := range tests {
		if got := NormalizeHostname(tt.in); got != tt.want {
			t.Errorf("NormalizeHostname(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCanonical(t *testing.T) {
	tests := []struct {
		in    string
		multi bool
		want  string // "" = error expected
	}{
		{"plex", false, "plex"},
		{"PLEX", false, "plex"},
		{"plex.lan", false, "plex"},
		{"plex.lan.", false, "plex"},
		{"media.plex", true, "media.plex"},
		{"media.plex.lan", true, "media.plex"},
		{"media.plex", false, ""},
		{"", false, ""},
		{".lan", false, ""},
		{"lan", false, ""},
		{"x.lan.lan", true, ""},
		{"localhost", false, ""},
		{"localdns", false, ""},
		{"-bad", false, ""},
		{"bad-", false, ""},
		{"under_score", false, ""},
		{"a..b", true, ""},
		{"sp ace", false, ""},
		{"123", false, "123"},
		{strings.Repeat("a", 63), false, strings.Repeat("a", 63)},
		{strings.Repeat("a", 64), false, ""},
		{strings.Repeat("abcdefg.", 31) + "abc", true, ""}, // 251 + ".lan" > 253
	}
	for _, tt := range tests {
		got, err := Canonical(tt.in, "lan", tt.multi)
		if tt.want == "" {
			if err == nil {
				t.Errorf("Canonical(%q, multi=%v) = %q, want error", tt.in, tt.multi, got)
			} else if !errors.Is(err, ErrInvalid) {
				t.Errorf("Canonical(%q): error %v does not wrap ErrInvalid", tt.in, err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("Canonical(%q, multi=%v) = %q, %v; want %q", tt.in, tt.multi, got, err, tt.want)
		}
	}
}

func TestValidSuffix(t *testing.T) {
	for _, ok := range []string{"lan", "home.arpa", "x1"} {
		if err := ValidSuffix(ok); err != nil {
			t.Errorf("ValidSuffix(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".lan", "LAN", "a_b", "-x"} {
		if err := ValidSuffix(bad); err == nil {
			t.Errorf("ValidSuffix(%q) = nil, want error", bad)
		}
	}
}

func TestWithNumber(t *testing.T) {
	if got := WithNumber("test-vm1", 2); got != "test-vm1-2" {
		t.Errorf("got %q", got)
	}
	long := strings.Repeat("a", 63)
	got := WithNumber(long, 12)
	if len(got) != 63 || !strings.HasSuffix(got, "-12") {
		t.Errorf("WithNumber(long) = %q (len %d)", got, len(got))
	}
	// Truncation must not leave "--".
	got = WithNumber(strings.Repeat("a", 60)+"-bc", 2)
	if err := ValidLabel(got); err != nil || strings.Contains(got, "--") {
		t.Errorf("WithNumber = %q, %v", got, err)
	}
}
