package sysdns

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Hosts-file block markers (DESIGN.md §9.4). Matching uses the prefixes, so
// a block written by any version is recognised.
const (
	HostsBegin       = "# BEGIN localdns (managed — do not edit)"
	HostsEnd         = "# END localdns"
	hostsBeginPrefix = "# BEGIN localdns"
)

// ErrUnterminatedBlock means the hosts file has a BEGIN marker without an
// END marker. localdns refuses to edit such a file rather than guess where
// its block ends.
var ErrUnterminatedBlock = errors.New("hosts file has a \"# BEGIN localdns\" line without a matching \"# END localdns\" line; fix or remove it by hand")

// Host is one name for the hosts file: Name is without the suffix.
type Host struct {
	Name string
	IP   netip.Addr
}

// HostsLines renders the block body: "ip  name.suffix name" per host.
func HostsLines(suffix string, hosts []Host) []string {
	lines := make([]string, 0, len(hosts))
	for _, h := range hosts {
		lines = append(lines, fmt.Sprintf("%-15s %s.%s %s", h.IP, h.Name, suffix, h.Name))
	}
	return lines
}

// ReplaceHostsBlock returns content with every localdns block removed and,
// if lines is non-nil, one block holding lines put where the first block was
// (or appended at the end). Everything outside the block is kept byte for
// byte. Line endings follow the file (CRLF if it uses CRLF). A file without
// a trailing newline gets one before an appended block.
func ReplaceHostsBlock(content []byte, lines []string) ([]byte, error) {
	eol := "\n"
	if bytes.Contains(content, []byte("\r\n")) {
		eol = "\r\n"
	}
	raw := bytes.SplitAfter(content, []byte("\n"))
	if n := len(raw); n > 0 && len(raw[n-1]) == 0 {
		raw = raw[:n-1]
	}
	var block []byte
	if lines != nil {
		var b strings.Builder
		b.WriteString(HostsBegin + eol)
		for _, l := range lines {
			b.WriteString(l + eol)
		}
		b.WriteString(HostsEnd + eol)
		block = []byte(b.String())
	}

	var out bytes.Buffer
	out.Grow(len(content) + len(block))
	inserted := false
	for i := 0; i < len(raw); i++ {
		if !strings.HasPrefix(lineKey(raw[i]), hostsBeginPrefix) {
			out.Write(raw[i])
			continue
		}
		end := -1
		for j := i + 1; j < len(raw); j++ {
			k := lineKey(raw[j])
			if strings.HasPrefix(k, hostsBeginPrefix) {
				break // nested BEGIN: treat as unterminated
			}
			if strings.HasPrefix(k, HostsEnd) {
				end = j
				break
			}
		}
		if end < 0 {
			return nil, ErrUnterminatedBlock
		}
		if !inserted && block != nil {
			out.Write(block)
		}
		inserted = true
		i = end
	}
	if !inserted && block != nil {
		if b := out.Bytes(); len(b) > 0 && b[len(b)-1] != '\n' {
			out.WriteString(eol)
		}
		out.Write(block)
	}
	return out.Bytes(), nil
}

func lineKey(l []byte) string {
	return strings.TrimSpace(string(l))
}

// HostsBlock returns the body lines of the first localdns block, or ok=false
// if there is none.
func HostsBlock(content []byte) (lines []string, ok bool) {
	in := false
	for _, l := range strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n") {
		k := strings.TrimSpace(l)
		switch {
		case !in && strings.HasPrefix(k, hostsBeginPrefix):
			in = true
		case in && strings.HasPrefix(k, HostsEnd):
			return lines, true
		case in:
			lines = append(lines, l)
		}
	}
	return nil, false
}

// resolveInRoot follows symlinks of a logical path (like /etc/hosts →
// /private/etc/hosts on macOS) while keeping absolute targets inside root.
// It returns the real on-disk path. A missing final file is fine.
func resolveInRoot(root, logical string) (string, error) {
	p := logical
	for range 16 {
		disk := filepath.Join(root, p)
		fi, err := os.Lstat(disk)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return disk, nil
		}
		target, err := os.Readlink(disk)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			p = target
		} else {
			p = filepath.Join(filepath.Dir(p), target)
		}
	}
	return "", fmt.Errorf("%s: too many symlinks", logical)
}

// editHosts applies ReplaceHostsBlock to the hosts file and writes it
// atomically if the content changes. It reports whether it wrote.
func editHosts(root, logical string, lines []string) (bool, error) {
	path, err := resolveInRoot(root, logical)
	if err != nil {
		return false, err
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if errors.Is(err, os.ErrNotExist) && lines == nil {
		return false, nil
	}
	data, err := ReplaceHostsBlock(old, lines)
	if err != nil {
		return false, fmt.Errorf("%s: %w", logical, err)
	}
	if bytes.Equal(old, data) {
		return false, nil
	}
	if err := writeFileLike(path, data, 0o644); err != nil {
		return false, err
	}
	return true, nil
}
