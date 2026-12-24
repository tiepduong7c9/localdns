package sysdns

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const blk = HostsBegin + "\n" + "a\n" + HostsEnd + "\n"

func TestReplaceHostsBlock(t *testing.T) {
	a := []string{"a"}
	tests := []struct {
		name  string
		in    string
		lines []string
		want  string
	}{
		{"empty file", "", a, blk},
		{"empty file remove", "", nil, ""},
		{"append", "127.0.0.1 localhost\n", a, "127.0.0.1 localhost\n" + blk},
		{"no trailing newline", "127.0.0.1 localhost", a, "127.0.0.1 localhost\n" + blk},
		{"crlf", "127.0.0.1 localhost\r\n::1 localhost\r\n", a,
			"127.0.0.1 localhost\r\n::1 localhost\r\n" + HostsBegin + "\r\na\r\n" + HostsEnd + "\r\n"},
		{"crlf no trailing newline", "127.0.0.1 localhost\r\n::1 localhost", a,
			"127.0.0.1 localhost\r\n::1 localhost\r\n" + HostsBegin + "\r\na\r\n" + HostsEnd + "\r\n"},
		{"replace in place keeps foreign entries", "1.1.1.1 x\n" + HostsBegin + "\nold\nold2\n" + HostsEnd + "\n2.2.2.2 y # comment\n", a,
			"1.1.1.1 x\n" + blk + "2.2.2.2 y # comment\n"},
		{"older marker text and spaces", "1.1.1.1 x\n  # BEGIN localdns v0\nold\n# END localdns  \n", a,
			"1.1.1.1 x\n" + blk},
		{"two blocks collapse into the first", HostsBegin + "\nold\n" + HostsEnd + "\nmid\n" + HostsBegin + "\nold\n" + HostsEnd + "\n", a,
			blk + "mid\n"},
		{"remove", "1.1.1.1 x\n" + HostsBegin + "\nold\n" + HostsEnd + "\n2.2.2.2 y", nil, "1.1.1.1 x\n2.2.2.2 y"},
		{"remove last block without trailing newline", "1.1.1.1 x\n" + HostsBegin + "\nold\n" + HostsEnd, nil, "1.1.1.1 x\n"},
		{"empty block", "1.1.1.1 x\n", []string{}, "1.1.1.1 x\n" + HostsBegin + "\n" + HostsEnd + "\n"},
		{"stray END is foreign", "# END localdns\n1.1.1.1 x\n", a, "# END localdns\n1.1.1.1 x\n" + blk},
		{"lookalike lines untouched", "#BEGIN localdns\n1.1.1.1 localdns\n", nil, "#BEGIN localdns\n1.1.1.1 localdns\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReplaceHostsBlock([]byte(tt.in), tt.lines)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got\n%q\nwant\n%q", got, tt.want)
			}
			again, err := ReplaceHostsBlock(got, tt.lines)
			if err != nil || string(again) != string(got) {
				t.Errorf("not idempotent: %q %v", again, err)
			}
			if tt.lines != nil {
				if body, ok := HostsBlock(got); !ok || !slices.Equal(body, tt.lines) {
					t.Errorf("HostsBlock = %q %v", body, ok)
				}
				removed, _ := ReplaceHostsBlock(got, nil)
				if _, ok := HostsBlock(removed); ok {
					t.Errorf("block left after removal: %q", removed)
				}
			}
		})
	}
}

func TestReplaceHostsBlockUnterminated(t *testing.T) {
	for _, in := range []string{
		"1.1.1.1 x\n" + HostsBegin + "\n2.2.2.2 y\n",
		HostsBegin + "\n" + HostsBegin + "\nx\n" + HostsEnd + "\n",
	} {
		if _, err := ReplaceHostsBlock([]byte(in), []string{"a"}); !errors.Is(err, ErrUnterminatedBlock) {
			t.Errorf("%q: err = %v", in, err)
		}
		if _, err := ReplaceHostsBlock([]byte(in), nil); !errors.Is(err, ErrUnterminatedBlock) {
			t.Errorf("%q remove: err = %v", in, err)
		}
	}
}

func TestHostsLines(t *testing.T) {
	got := HostsLines("lan", []Host{
		{Name: "test-vm1", IP: netip.MustParseAddr("192.168.1.31")},
		{Name: "media.plex", IP: netip.MustParseAddr("10.0.0.2")},
	})
	want := []string{
		"192.168.1.31    test-vm1.lan test-vm1",
		"10.0.0.2        media.plex.lan media.plex",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestEditHostsKeepsModeAndFollowsSymlink(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "private/etc"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	real := filepath.Join(root, "private/etc/hosts")
	if err := os.WriteFile(real, []byte("127.0.0.1 localhost"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Absolute link target, like macOS: /etc/hosts → /private/etc/hosts.
	if err := os.Symlink("/private/etc/hosts", filepath.Join(root, "etc/hosts")); err != nil {
		t.Fatal(err)
	}
	changed, err := editHosts(root, HostsPath, []string{"1.2.3.4 a.lan a"})
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if fi, err := os.Lstat(filepath.Join(root, "etc/hosts")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: %v %v", fi, err)
	}
	fi, _ := os.Stat(real)
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v", fi.Mode())
	}
	data, _ := os.ReadFile(real)
	if want := "127.0.0.1 localhost\n" + HostsBegin + "\n1.2.3.4 a.lan a\n" + HostsEnd + "\n"; string(data) != want {
		t.Errorf("content %q", data)
	}
	if changed, err := editHosts(root, HostsPath, []string{"1.2.3.4 a.lan a"}); changed || err != nil {
		t.Errorf("rewrite of identical content: %v %v", changed, err)
	}
	if changed, err := editHosts(root, HostsPath, nil); !changed || err != nil {
		t.Fatal(changed, err)
	}
	data, _ = os.ReadFile(real)
	if string(data) != "127.0.0.1 localhost\n" {
		t.Errorf("after removal %q", data)
	}
	entries, _ := os.ReadDir(filepath.Join(root, "private/etc"))
	if len(entries) != 1 {
		t.Errorf("temp files left: %v", entries)
	}
}
