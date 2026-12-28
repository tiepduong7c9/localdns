package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/dnsserver"
	"github.com/tiepduong7c9/localdns/internal/server"
)

// TestMain keeps `status` from reading a real agent state dir on this machine.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "localdns-cli-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("LOCALDNS_STATE_DIR", dir)
	// Never touch the real system, even if the tests run as root: system
	// paths go to a temp root, commands to a recorder, and the process
	// looks unprivileged unless a test says otherwise.
	sysRoot = filepath.Join(dir, "root")
	os.MkdirAll(filepath.Join(sysRoot, "etc"), 0o755)
	os.MkdirAll(filepath.Join(sysRoot, "run/systemd/system"), 0o755)
	sysRunner = &cmdRecorder{}
	agentConfigPath = filepath.Join(sysRoot, agent.DefaultConfigPath)
	geteuid = func() int { return 1000 }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// The agent runs next to the main node (both on loopback here), so it is
// linked to the main node's own record "nas" (self_ip 192.168.1.10): one
// name, the server's IP, and status shows both sections.
func TestCLIAgentStatus(t *testing.T) {
	addr, dataDir := startServer(t)
	join, err := server.ReadTokenFile(filepath.Join(dataDir, server.JoinTokenFile), "ldj1")
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.JoinToken, cfg.StateDir = addr, join.String(), stateDir
	cfg.Listen = "127.0.0.1:0"
	a, err := agent.New(agent.Options{
		Config:   cfg,
		IPSource: agent.FixedIPSource(netip.MustParseAddr("192.168.1.11")),
		Hostname: func() (string, error) { return "alpha", nil },
		DNS:      dnsserver.Factory(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(20 * time.Second) // generous for loaded CI runners
	for {
		st, err := agent.ReadStatus(stateDir)
		if err == nil && st.MapVersion > 0 && st.Connected && st.Registered {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not sync: %+v", a.Status())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Agent + main node (admin token found in the data dir).
	out, errOut, code := runCLI(t, "status", "--state-dir", stateDir, "--server", addr, "--data-dir", dataDir)
	for _, want := range []string{"agent:", "running (pid", "main node:", "connected",
		"nas.lan → 192.168.1.10 (the main node's own record", "records", "nodes:", "1 (1 online)",
		"own name:      nas.lan → 192.168.1.10 (the agent on the main node is linked to it)"} {
		if !strings.Contains(out, want) {
			t.Errorf("status missing %q:\n%s", want, out)
		}
	}
	if code != 0 {
		t.Errorf("code %d: %s", code, errOut)
	}

	if !strings.Contains(out, "dns:") || !strings.Contains(out, "udp+tcp, up") {
		t.Errorf("status lacks the DNS line:\n%s", out)
	}

	// resolve finds the responder through status.json and expands bare names.
	out, errOut, code = runCLI(t, "resolve", "nas", "--state-dir", stateDir)
	if code != 0 || !strings.Contains(out, "nas.lan.\t10\tIN\tA\t192.168.1.10") || !strings.Contains(out, "/udp") {
		t.Errorf("resolve nas: code %d err %q\n%s", code, errOut, out)
	}
	out, _, code = runCLI(t, "resolve", "NAS.lan.", "--tcp", "--state-dir", stateDir)
	if code != 0 || !strings.Contains(out, "192.168.1.10") || !strings.Contains(out, "/tcp") {
		t.Errorf("resolve --tcp: code %d\n%s", code, out)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"nope"}, "NXDOMAIN"},
		{[]string{"nas", "--type", "AAAA"}, "no AAAA record"},
		{[]string{"example.com."}, "REFUSED"},
		{[]string{"nas", "--type", "BOGUS"}, "unknown type"},
		{[]string{"nas", "--dns", "127.0.0.1:1"}, "is the agent running"},
		{[]string{"alpha"}, "NXDOMAIN"}, // the hostname does not become a second name
	} {
		_, errOut, code := runCLI(t, append(append([]string{"resolve"}, tc.args...), "--state-dir", stateDir)...)
		if code == 0 || !strings.Contains(errOut, tc.want) {
			t.Errorf("resolve %v: code %d, err %q (want %q)", tc.args, code, errOut, tc.want)
		}
	}
	out, _, code = runCLI(t, "resolve", "lan.", "--type", "soa", "--state-dir", stateDir)
	if code != 0 || !strings.Contains(out, "SOA\tlocalhost. hostmaster.lan.") {
		t.Errorf("resolve SOA: code %d\n%s", code, out)
	}

	// Agent machine without an admin token: agent section only, success.
	out, errOut, code = runCLI(t, "status", "--state-dir", stateDir, "--data-dir", t.TempDir())
	if code != 0 || !strings.Contains(out, "nas.lan") || strings.Contains(out, "nodes:") {
		t.Errorf("agent only: code %d err %q\n%s", code, errOut, out)
	}

	cancel()
	<-done
	out, _, _ = runCLI(t, "status", "--state-dir", stateDir, "--data-dir", t.TempDir())
	if !strings.Contains(out, "stopped") || !strings.Contains(out, "udp+tcp, down") {
		t.Errorf("after stop:\n%s", out)
	}
}

func TestCLIAgentConfig(t *testing.T) {
	dir := t.TempDir()
	// Missing required settings → error, not a hang.
	_, errOut, code := runCLI(t, "agent", "-config", filepath.Join(dir, "none.conf"))
	if code == 0 || !strings.Contains(errOut, "no such file") {
		t.Errorf("missing explicit config: code %d err %q", code, errOut)
	}
	_, errOut, code = runCLI(t, "agent", "-state-dir", dir, "-config", "/nonexistent-default")
	if code == 0 {
		t.Errorf("no join token: code %d err %q", code, errOut)
	}
	// Default config path that does not exist is fine; flags supply the rest.
	cfg, err := agentConfig(filepath.Join(dir, "absent.conf"), false)
	if err != nil || cfg.Suffix != "lan" {
		t.Errorf("absent default config: %+v %v", cfg, err)
	}
	p := filepath.Join(dir, "agent.conf")
	os.WriteFile(p, []byte("server = \"10.0.0.1\"\nname = \"box\"\n"), 0o600)
	cfg, err = agentConfig(p, true)
	if err != nil || cfg.Server != "10.0.0.1" || cfg.Name != "box" {
		t.Errorf("config: %+v %v", cfg, err)
	}
	_, errOut, code = runCLI(t, "agent", "-config", p, "-state-dir", dir)
	if code == 0 || !strings.Contains(errOut, "join_token") {
		t.Errorf("config without token: code %d err %q", code, errOut)
	}
	if _, _, code := runCLI(t, "agent", "extra"); code != 2 {
		t.Errorf("extra arg: code %d", code)
	}
}
