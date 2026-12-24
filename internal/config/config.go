// Package config parses localdns config files: flat `key = value` lines, a
// subset of TOML. Values are double-quoted strings, true/false or bare words
// (numbers, durations). '#' starts a comment outside quotes.
package config

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Values is a parsed config file.
type Values map[string]string

// ParseFile reads and parses a config file.
func ParseFile(path string) (Values, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// Parse parses config text.
func Parse(r io.Reader) (Values, error) {
	v := Values{}
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		s := strings.TrimSpace(sc.Text())
		if s == "" || s[0] == '#' {
			continue
		}
		k, val, ok := strings.Cut(s, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", line)
		}
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, " \t\"") {
			return nil, fmt.Errorf("line %d: invalid key %q", line, k)
		}
		if _, dup := v[k]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", line, k)
		}
		parsed, err := parseValue(strings.TrimSpace(val))
		if err != nil {
			return nil, fmt.Errorf("line %d: %s: %w", line, k, err)
		}
		v[k] = parsed
	}
	return v, sc.Err()
}

func parseValue(s string) (string, error) {
	if strings.HasPrefix(s, `"`) {
		// Find the closing quote, honouring backslash escapes.
		end := -1
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				end = i
				break
			}
		}
		if end < 0 {
			return "", fmt.Errorf("unterminated string")
		}
		rest := strings.TrimSpace(s[end+1:])
		if rest != "" && rest[0] != '#' {
			return "", fmt.Errorf("unexpected text after string: %q", rest)
		}
		return strconv.Unquote(s[:end+1])
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		return "", fmt.Errorf("missing value")
	}
	return s, nil
}

// Binder applies Values to typed fields and reports unknown keys.
type Binder struct {
	v    Values
	used map[string]bool
	err  error
}

// Bind starts binding v.
func Bind(v Values) *Binder { return &Binder{v: v, used: map[string]bool{}} }

func (b *Binder) get(k string) (string, bool) {
	s, ok := b.v[k]
	if ok {
		b.used[k] = true
	}
	return s, ok && b.err == nil
}

func (b *Binder) fail(k string, err error) {
	if b.err == nil {
		b.err = fmt.Errorf("%s: %w", k, err)
	}
}

// String sets *dst if k is present.
func (b *Binder) String(k string, dst *string) {
	if s, ok := b.get(k); ok {
		*dst = s
	}
}

// Bool sets *dst if k is present.
func (b *Binder) Bool(k string, dst *bool) {
	if s, ok := b.get(k); ok {
		x, err := strconv.ParseBool(s)
		if err != nil {
			b.fail(k, err)
			return
		}
		*dst = x
	}
}

// Int sets *dst if k is present.
func (b *Binder) Int(k string, dst *int) {
	if s, ok := b.get(k); ok {
		x, err := strconv.Atoi(s)
		if err != nil {
			b.fail(k, err)
			return
		}
		*dst = x
	}
}

// Duration sets *dst if k is present.
func (b *Binder) Duration(k string, dst *time.Duration) {
	if s, ok := b.get(k); ok {
		x, err := time.ParseDuration(s)
		if err != nil {
			b.fail(k, err)
			return
		}
		*dst = x
	}
}

// Err returns the first conversion error or an error naming unknown keys.
func (b *Binder) Err() error {
	if b.err != nil {
		return b.err
	}
	var unknown []string
	for k := range b.v {
		if !b.used[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("unknown key(s): %s", strings.Join(unknown, ", "))
	}
	return nil
}
