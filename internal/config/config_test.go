package config

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	in := `
# comment
listen      = ":7053"        # trailing comment
suffix      = "lan"
data_dir    = "/var/lib/local#dns"
register_self = true
node_expiry = 720h
empty       = ""
escaped     = "a\"b"
`
	v, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"listen": ":7053", "suffix": "lan", "data_dir": "/var/lib/local#dns",
		"register_self": "true", "node_expiry": "720h", "empty": "", "escaped": `a"b`,
	}
	for k, w := range want {
		if v[k] != w {
			t.Errorf("%s = %q, want %q", k, v[k], w)
		}
	}
	if len(v) != len(want) {
		t.Errorf("got %d keys, want %d", len(v), len(want))
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"novalue",
		"a = ",
		`a = "unterminated`,
		`a = "x" junk`,
		"a = 1\na = 2",
		"bad key = 1",
		"= 1",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", in)
		}
	}
}

func TestBind(t *testing.T) {
	v := Values{"s": "x", "b": "true", "d": "90s"}
	var (
		s string
		b bool
		d time.Duration
	)
	bd := Bind(v)
	bd.String("s", &s)
	bd.Bool("b", &b)
	bd.Duration("d", &d)
	if err := bd.Err(); err != nil || s != "x" || !b || d != 90*time.Second {
		t.Errorf("got %q %v %v, err %v", s, b, d, err)
	}

	bd = Bind(Values{"b": "maybe"})
	bd.Bool("b", &b)
	if bd.Err() == nil {
		t.Error("bad bool accepted")
	}
	bd = Bind(Values{"typo": "1"})
	bd.String("s", &s)
	if err := bd.Err(); err == nil || !strings.Contains(err.Error(), "typo") {
		t.Errorf("unknown key error = %v", err)
	}
}
