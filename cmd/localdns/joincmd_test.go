package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tiepduong7c9/localdns/internal/server"
)

func TestJoinCommandText(t *testing.T) {
	const tok = "ldj1-abc_DEF"
	for _, tc := range []struct{ ver, addr, want string }{
		{"v0.3.0", "192.168.1.220", "curl -fsSL https://github.com/tiepduong7c9/localdns/releases/download/v0.3.0/install.sh | sh -s -- --join-token ldj1-abc_DEF --server 192.168.1.220"},
		{"v1.2.3-rc.1", "", "curl -fsSL https://github.com/tiepduong7c9/localdns/releases/download/v1.2.3-rc.1/install.sh | sh -s -- --join-token ldj1-abc_DEF"},
		{"dev", "10.0.0.5:9000", "curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --join-token ldj1-abc_DEF --server 10.0.0.5:9000"},
		{"v1.2", "", "curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --join-token ldj1-abc_DEF"},
	} {
		if got := joinCommand(tc.ver, tok, tc.addr); got != tc.want {
			t.Errorf("joinCommand(%q, %q):\n got %s\nwant %s", tc.ver, tc.addr, got, tc.want)
		}
	}
	// Anything unusual in the token is quoted for the shell.
	if got := joinCommand("dev", "a b'c", ""); !strings.HasSuffix(got, `--join-token 'a b'\''c'`) {
		t.Errorf("quoting: %s", got)
	}
}

func TestMainNodeAddr(t *testing.T) {
	old := lanIP
	t.Cleanup(func() { lanIP = old })
	lanIP = func(context.Context) (netip.Addr, error) { return netip.MustParseAddr("192.168.1.50"), nil }

	for _, tc := range []struct {
		name string
		cfg  server.Config
		want string
	}{
		{"detected", server.Config{Listen: ":7053"}, "192.168.1.50"},
		{"self_ip", server.Config{Listen: ":7053", SelfIP: "192.168.1.220"}, "192.168.1.220"},
		{"self_ip other port", server.Config{Listen: "0.0.0.0:9443", SelfIP: "192.168.1.220"}, "192.168.1.220:9443"},
		{"advertise wins", server.Config{Listen: ":7053", SelfIP: "192.168.1.220", Advertise: "192.168.1.221"}, "192.168.1.221"},
		{"advertise port", server.Config{Listen: ":7053", Advertise: "192.168.1.221:8443"}, "192.168.1.221:8443"},
		{"advertise default port", server.Config{Listen: ":7053", Advertise: "192.168.1.221:7053"}, "192.168.1.221"},
	} {
		got, err := mainNodeAddr(context.Background(), tc.cfg)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}

	lanIP = func(context.Context) (netip.Addr, error) { return netip.Addr{}, errors.New("no LAN") }
	if _, err := mainNodeAddr(context.Background(), server.Config{Listen: ":7053"}); err == nil {
		t.Error("no LAN address: no error")
	}
}

func TestCLIServerJoinCommand(t *testing.T) {
	_, dir := startServer(t)
	want, _, code := runCLI(t, "server", "token", "--data-dir", dir)
	if code != 0 || !strings.HasPrefix(want, "ldj1-") {
		t.Fatalf("server token: code %d out %q", code, want)
	}
	want = strings.TrimSpace(want)

	conf := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(conf, []byte("self_ip = \"192.168.1.220\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := version
	t.Cleanup(func() { version = old })
	version = "v0.3.0"

	out, errOut, code := runCLI(t, "server", "join-command", "--data-dir", dir)
	wantOut := "On the new machine (macOS or Linux), run:\n\n" +
		"  curl -fsSL https://get.tiepduong.dev/localdns | sh\n\n" +
		"press Enter at the join token question, and approve it here with:\n\n" +
		"  localdns pending\n  localdns approve <code>\n\n" +
		"Main node address, if it is not found automatically: 192.168.1.220\n\n" +
		"Or paste this join token when asked (no approval needed):\n\n  " + want + "\n\n" +
		"Non-interactive (scripts):\n\n" +
		"  curl -fsSL https://github.com/tiepduong7c9/localdns/releases/download/v0.3.0/install.sh | sh -s -- --join-token " + shellQuote(want) + " --server 192.168.1.220\n"
	if code != 0 || out != wantOut {
		t.Errorf("join-command: code %d err %q\n got %q\nwant %q", code, errOut, out, wantOut)
	}

	// With approval joins off, the token is the interactive way.
	if err := os.WriteFile(conf, []byte("self_ip = \"192.168.1.220\"\napproval_join = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, _ = runCLI(t, "server", "join-command", "--data-dir", dir)
	if strings.Contains(out, "approve") || !strings.Contains(out, "and paste this join token when asked:\n\n  "+want+"\n") {
		t.Errorf("approval off: %q", out)
	}
	os.WriteFile(conf, []byte("self_ip = \"192.168.1.220\"\n"), 0o644)

	out, _, code = runCLI(t, "server", "join-command", "--data-dir", dir, "--server-addr", "dns.lan:7053")
	if code != 0 || !strings.HasSuffix(out, " --server dns.lan:7053\n") || !strings.Contains(out, "automatically: dns.lan:7053\n") {
		t.Errorf("--server-addr: code %d out %q", code, out)
	}
	out, _, code = runCLI(t, "server", "join-command", "--data-dir", dir, "--no-server")
	if code != 0 || strings.Contains(out, "--server") || strings.Contains(out, "Main node address") || !strings.HasSuffix(out, shellQuote(want)+"\n") {
		t.Errorf("--no-server: code %d out %q", code, out)
	}

	version = "dev"
	out, _, _ = runCLI(t, "server", "join-command", "--data-dir", dir)
	if strings.Contains(out, "github.com") || strings.Count(out, "https://get.tiepduong.dev/localdns |") != 2 {
		t.Errorf("dev build should use the short URL in both forms: %q", out)
	}

	for _, args := range [][]string{
		{"--no-server", "--server-addr", "1.2.3.4"},
		{"--server-addr", "http://x"},
		{"--server-addr", "1.2.3.4:0"},
		{"extra"},
	} {
		if _, _, code := runCLI(t, append([]string{"server", "join-command", "--data-dir", dir}, args...)...); code != 2 {
			t.Errorf("%v: code %d, want 2", args, code)
		}
	}
}

// install.sh prints the short address in its messages; it must stay the
// same as installURL.
func TestInstallScriptShortURL(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nshort_url=\""+installURL+"\"\n") {
		t.Errorf("install.sh short_url differs from installURL %q", installURL)
	}
}
