package main

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tiepduong7c9/localdns/internal/server"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// startDiscoveryServer runs a main node with its discovery responder on loopback.
func startDiscoveryServer(t *testing.T) (disc string, s *server.Server) {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RegisterSelf = false
	cfg.Listen = "127.0.0.1:0"
	cfg.Discovery = ""
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { s.Serve(ctx, ln); done <- struct{}{} }()
	go func() { s.ServeDiscovery(ctx, pc, uint16(ln.Addr().(*net.TCPAddr).Port)); done <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-done; <-done })
	return pc.LocalAddr().String(), s
}

func TestDiscoverCommand(t *testing.T) {
	disc, s := startDiscoveryServer(t)
	noConf := filepath.Join(t.TempDir(), "none.conf")
	t.Setenv("LOCALDNS_JOIN_TOKEN", "")
	fp := token.FormatFingerprint(s.Fingerprint())

	out, errOut, code := runCLI(t, "discover", "--config", noConf, "--target", disc, "--wait", "400ms", "--join-token", s.JoinToken())
	if code != 0 {
		t.Fatalf("code %d err %q out:\n%s", code, errOut, out)
	}
	if strings.Contains(out, "hint:") {
		t.Errorf("hint printed although a server answered:\n%s", out)
	}
	for _, w := range []string{"sent to:   " + disc, "pinned:    " + fp + " (from --join-token)", fp, "yes    yes  ← chosen"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}

	// Another server's token: the answer is listed but does not match.
	other := token.New(token.Join, make([]byte, token.FingerprintLen)).String()
	out, errOut, code = runCLI(t, "discover", "--config", noConf, "--target", disc, "--wait", "400ms", "--join-token", other)
	if code != 1 || !strings.Contains(out, "  no ") || strings.Contains(out, "chosen") || !strings.Contains(errOut, "none matches") {
		t.Errorf("wrong token: code %d err %q out:\n%s", code, errOut, out)
	}

	// No token at all: answers shown, match unknown.
	out, _, code = runCLI(t, "discover", "--config", noConf, "--target", disc, "--wait", "400ms")
	if code != 0 || !strings.Contains(out, "no join token") || !strings.Contains(out, fp) {
		t.Errorf("no token: code %d out:\n%s", code, out)
	}

	// Nothing listening.
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer pc.Close()
	out, errOut, code = runCLI(t, "discover", "--config", noConf, "--target", pc.LocalAddr().String(), "--wait", "300ms", "--join-token", s.JoinToken())
	if code != 1 || !strings.Contains(out, "no answers") || !strings.Contains(errOut, "no main node answered") {
		t.Errorf("silent: code %d err %q out:\n%s", code, errOut, out)
	}
	for _, w := range []string{"hint: no main node answered", "7053/tcp and 7054/udp", "Control Panel → Security → Firewall", "network_mode: host", "--target address is the main node's LAN IP"} {
		if !strings.Contains(out, w) {
			t.Errorf("silent: hint lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "try --target") || strings.Contains(out, "firewall-cmd") {
		t.Errorf("silent with --target: should not suggest --target or the reply firewall rule:\n%s", out)
	}

	// Broadcast mode: the hint also names the agent-side firewall (firewalld
	// drops replies to broadcasts) with both fixes.
	var buf strings.Builder
	printNoAnswerHint(&buf, false)
	for _, w := range []string{"try --target", "THIS machine's firewall", "firewalld", "--server <main-node-IP>",
		`sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source-port port="7054" protocol="udp" accept'`,
		"sudo firewall-cmd --reload"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("broadcast hint lacks %q:\n%s", w, buf.String())
		}
	}

	if _, _, code := runCLI(t, "discover", "--target", "nas.lan"); code != 2 {
		t.Errorf("bad target: code %d", code)
	}
}
