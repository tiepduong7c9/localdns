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
	"github.com/tiepduong7c9/localdns/internal/server"
)

// TestMain keeps `status` from reading a real agent state dir on this machine.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "localdns-cli-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("LOCALDNS_STATE_DIR", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestCLIAgentStatus(t *testing.T) {
	addr, dataDir := startServer(t)
	join, err := server.ReadTokenFile(filepath.Join(dataDir, server.JoinTokenFile), "ldj1")
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.JoinToken, cfg.StateDir = addr, join.String(), stateDir
	a, err := agent.New(agent.Options{
		Config:   cfg,
		IPSource: agent.FixedIPSource(netip.MustParseAddr("192.168.1.11")),
		Hostname: func() (string, error) { return "alpha", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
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
	for _, want := range []string{"agent:", "running (pid", "main node:", "connected", "alpha.lan → 192.168.1.11",
		"records", "nodes:", "2 (2 online)"} {
		if !strings.Contains(out, want) {
			t.Errorf("status missing %q:\n%s", want, out)
		}
	}
	if code != 0 {
		t.Errorf("code %d: %s", code, errOut)
	}

	// Agent machine without an admin token: agent section only, success.
	out, errOut, code = runCLI(t, "status", "--state-dir", stateDir, "--data-dir", t.TempDir())
	if code != 0 || !strings.Contains(out, "alpha.lan") || strings.Contains(out, "nodes:") {
		t.Errorf("agent only: code %d err %q\n%s", code, errOut, out)
	}

	cancel()
	<-done
	out, _, _ = runCLI(t, "status", "--state-dir", stateDir, "--data-dir", t.TempDir())
	if !strings.Contains(out, "stopped") {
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
