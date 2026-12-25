package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
	"github.com/tiepduong7c9/localdns/internal/token"
)

type cmdRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *cmdRecorder) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, strings.Join(append([]string{name}, args...), " "))
	return "", nil
}

func asRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { geteuid = old })
}

func testJoinToken() string {
	return token.New(token.Join, make([]byte, token.FingerprintLen)).String()
}

func TestShellQuote(t *testing.T) {
	got := shellJoin([]string{"/usr/local/bin/localdns", "install", "--server", "192.168.1.10:7053", "--name", "Tiep's Mac", "", "a b"})
	want := `/usr/local/bin/localdns install --server 192.168.1.10:7053 --name 'Tiep'\''s Mac' '' 'a b'`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestInstallNeedsRoot(t *testing.T) {
	tok := testJoinToken()
	conf := filepath.Join(t.TempDir(), "my agent.conf") // needs shell quoting
	out, errOut, code := runCLI(t, "install", "--config", conf, "--server", "192.168.1.10", "--join-token", tok, "--name", "my-mac")
	if code != 1 || !strings.Contains(errOut, "needs root") {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	exe, _ := os.Executable()
	wantCmd := "sudo " + shellJoin([]string{exe, "install", "--config", conf, "--server", "192.168.1.10", "--join-token", tok, "--name", "my-mac"})
	if !strings.Contains(out, wantCmd+"\n") {
		t.Errorf("sudo command missing:\n%s\nwant line: %s", out, wantCmd)
	}
	for _, w := range []string{"It will:", "write " + conf + " (mode 0600", "/usr/local/bin/localdns"} {
		if !strings.Contains(out, w) {
			t.Errorf("plan lacks %q:\n%s", w, out)
		}
	}
	if fileExists(conf) {
		t.Error("config written without root")
	}
}

func TestInstallValidatesFirst(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "agent.conf")
	out, errOut, code := runCLI(t, "install", "--config", conf, "--server", "192.168.1.10", "--join-token", "nope")
	if code != 1 || !strings.Contains(errOut, "join_token") || strings.Contains(out, "sudo") {
		t.Errorf("code %d out %q err %q", code, out, errOut)
	}
	// No --server is fine since M5: discovery, explained before the root check.
	out, errOut, code = runCLI(t, "install", "--config", conf, "--join-token", testJoinToken())
	if code != 1 || !strings.Contains(errOut, "needs root") || !strings.Contains(out, "UDP broadcast (port 7054)") {
		t.Errorf("no server: %d %q %q", code, out, errOut)
	}
	_, errOut, code = runCLI(t, "install", "server")
	if code != 2 || !strings.Contains(errOut, "Docker") {
		t.Errorf("install server: %d %q", code, errOut)
	}
	_, errOut, code = runCLI(t, "install", "--config", conf, "--server", "x", "--join-token", testJoinToken(), "--mode", "magic")
	if code != 1 || !strings.Contains(errOut, "mode") {
		t.Errorf("bad mode: %d %q", code, errOut)
	}
}

func TestUninstallAndCleanupNeedRoot(t *testing.T) {
	out, errOut, code := runCLI(t, "uninstall", "--purge")
	if code != 1 || !strings.Contains(errOut, "needs root") || !strings.Contains(out, "uninstall --purge\n") || !strings.Contains(out, "delete ") {
		t.Errorf("uninstall: %d %q %q", code, out, errOut)
	}
	out, _, code = runCLI(t, "agent", "--cleanup", "--state-dir", t.TempDir())
	if code != 1 || !strings.Contains(out, "agent --cleanup --state-dir") {
		t.Errorf("cleanup: %d %q", code, out)
	}
}

func TestAgentExplicitModeNeedsRoot(t *testing.T) {
	_, errOut, code := runCLI(t, "agent", "--state-dir", t.TempDir(), "--server", "127.0.0.1:1", "--join-token", testJoinToken(), "--mode", "hosts", "--listen", "127.0.0.1:0")
	if code != 1 || !strings.Contains(errOut, "needs root") {
		t.Errorf("%d %q", code, errOut)
	}
}

func TestAgentCleanupAsRoot(t *testing.T) {
	asRoot(t)
	state := t.TempDir()
	hosts := filepath.Join(sysRoot, "etc/hosts")
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	m, err := sysdns.NewManager(sysEnv(), sysdns.Settings{Mode: sysdns.ModeHosts, StateDir: state})
	if err != nil {
		t.Fatal(err)
	}
	m.Apply(context.Background(), sysdns.Desired{Suffix: "lan"})
	if !strings.Contains(readFileT(hosts), "BEGIN localdns") {
		t.Fatal("setup")
	}
	// A crashed agent: status shows the leftovers.
	os.WriteFile(filepath.Join(state, agent.StatusFile), []byte(`{"running":true,"pid":999999,"updated":"2026-01-01T00:00:00Z"}`), 0o644)
	out, _, _ := runCLI(t, "status", "--state-dir", state)
	if !strings.Contains(out, "leftover system DNS changes") || !strings.Contains(out, "localdns block in /etc/hosts") {
		t.Errorf("status:\n%s", out)
	}
	out, errOut, code := runCLI(t, "agent", "--cleanup", "--state-dir", state)
	if code != 0 || !strings.Contains(out, "removed localdns block in /etc/hosts") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if readFileT(hosts) != "127.0.0.1 localhost\n" {
		t.Errorf("hosts %q", readFileT(hosts))
	}
	out, _, _ = runCLI(t, "agent", "--cleanup", "--state-dir", state)
	if !strings.Contains(out, "nothing to clean up") {
		t.Error(out)
	}
}

func TestStatusShowsOSIntegration(t *testing.T) {
	state := t.TempDir()
	st := agent.Status{Running: true, PID: os.Getpid(), Updated: time.Now(), StatusIntervalS: 30, Suffix: "lan",
		OS: &sysdns.Status{Mode: "auto", Backend: sysdns.BackendMacOS, Applied: true, Healthy: false, Checks: []sysdns.Check{
			{Name: "resolver file", OK: true, Detail: "/etc/resolver/lan"},
			{Name: "search domain", OK: false, Detail: "lan is not in the search list"},
		}}}
	writeStatusFile(t, state, st)
	out, _, _ := runCLI(t, "status", "--state-dir", state)
	for _, w := range []string{"macos-resolver (mode auto) — applied, NOT healthy", "ok   resolver file: /etc/resolver/lan", "FAIL search domain: lan is not in the search list"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}
}

func writeStatusFile(t *testing.T, dir string, st agent.Status) {
	t.Helper()
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, agent.StatusFile), data, 0o644)
}

func readFileT(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func TestStatusShowsWarningButHealthy(t *testing.T) {
	state := t.TempDir()
	st := agent.Status{Running: true, PID: os.Getpid(), Updated: time.Now(), StatusIntervalS: 30, Suffix: "lan",
		OS: &sysdns.Status{Mode: "auto", Backend: sysdns.BackendMacOS, Applied: true, Healthy: true, Checks: []sysdns.Check{
			{Name: "search domain", OK: true, Detail: "lan (position 2 of 2: tailad2226.ts.net, lan)"},
			{Name: "search order", OK: true, Warn: true, Detail: "tailad2226.ts.net searched before lan"},
		}}}
	writeStatusFile(t, state, st)
	out, _, _ := runCLI(t, "status", "--state-dir", state)
	for _, w := range []string{"— applied, healthy (1 warning)", "ok   search domain:", "warn search order: tailad2226.ts.net searched before lan"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}
}

func TestStatusShowsDiscovery(t *testing.T) {
	state := t.TempDir()
	now := time.Now()
	st := agent.Status{Running: true, PID: os.Getpid(), Updated: now, StatusIntervalS: 30, Suffix: "lan",
		Server: "192.168.1.10:7053", ServerSource: agent.SourceDiscovered, Connected: true, LastContact: now,
		Discovery: &agent.DiscoveryStatus{State: agent.DiscFound, Port: 7054, Rounds: 2, LastFound: now.Add(-time.Minute), Found: "192.168.1.10:7053"}}
	writeStatusFile(t, state, st)
	out, _, _ := runCLI(t, "status", "--state-dir", state)
	for _, w := range []string{"192.168.1.10:7053 (discovered) — connected", "discovery:", "found 192.168.1.10:7053 1m ago — udp 7054, 2 rounds this run"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}

	st.Server, st.ServerSource, st.Connected = "", "", false
	st.Discovery = &agent.DiscoveryStatus{State: agent.DiscFailed, Port: 7054, Rounds: 1, LastError: "main node not found: no answer", NextRound: now.Add(30 * time.Second)}
	writeStatusFile(t, state, st)
	out, _, _ = runCLI(t, "status", "--state-dir", state)
	for _, w := range []string{"main node:  not found yet", "last search found nothing usable — udp 7054, 1 round this run, next in", "last result: main node not found: no answer"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}
}

// Right after install the agent may not have written status.json yet:
// status must say so instead of failing on the missing admin token.
func TestStatusInstalledWithoutStatusFile(t *testing.T) {
	state, data := t.TempDir(), t.TempDir()
	manifest := filepath.Join(state, "install.json")
	os.WriteFile(manifest, []byte("{}"), 0o644)

	out, errOut, code := runCLI(t, "status", "--state-dir", state, "--data-dir", data)
	if code != 0 || !strings.Contains(out, "agent:      starting (no status yet)") || strings.Contains(out+errOut, "admin token") {
		t.Errorf("fresh install: code %d out %q err %q", code, out, errOut)
	}

	old := time.Now().Add(-2 * agentStartGrace)
	os.Chtimes(manifest, old, old)
	out, errOut, code = runCLI(t, "status", "--state-dir", state, "--data-dir", data)
	if code != 1 || !strings.Contains(out, "installed, but not running") || !strings.Contains(errOut, "not running") ||
		strings.Contains(out+errOut, "admin token") {
		t.Errorf("stale install: code %d out %q err %q", code, out, errOut)
	}

	// The agent's identity file alone also marks an agent machine.
	os.Remove(manifest)
	os.WriteFile(filepath.Join(state, agent.StateFile), []byte("{}"), 0o600)
	if out, errOut, _ = runCLI(t, "status", "--state-dir", state, "--data-dir", data); strings.Contains(out+errOut, "admin token") {
		t.Errorf("agent.json present: out %q err %q", out, errOut)
	}

	// No agent at all (only a state dir, as on a Linux main node): the
	// main-node section and its admin-token error remain.
	_, errOut, code = runCLI(t, "status", "--state-dir", t.TempDir(), "--data-dir", data)
	if code != 1 || !strings.Contains(errOut, "admin token") {
		t.Errorf("no agent: code %d err %q", code, errOut)
	}
}

func TestWaitAgentStarted(t *testing.T) {
	oldSleep, oldWait := sleep, startWait
	sleep, startWait = func(time.Duration) {}, time.Second
	t.Cleanup(func() { sleep, startWait = oldSleep, oldWait })
	state := t.TempDir()
	since := time.Now()
	var b strings.Builder

	waitAgentStarted(&b, state, since)
	if !strings.Contains(b.String(), "has not reported its status") {
		t.Errorf("no status: %q", b.String())
	}

	// A status.json left by the previous run does not count.
	b.Reset()
	writeStatusFile(t, state, agent.Status{Running: true, PID: os.Getpid(), Started: since.Add(-time.Hour), Updated: time.Now(), StatusIntervalS: 30})
	waitAgentStarted(&b, state, since)
	if !strings.Contains(b.String(), "has not reported") {
		t.Errorf("old status: %q", b.String())
	}

	b.Reset()
	writeStatusFile(t, state, agent.Status{Running: true, PID: os.Getpid(), Started: since, Updated: time.Now(), StatusIntervalS: 30})
	waitAgentStarted(&b, state, since)
	if !strings.Contains(b.String(), "agent running (pid") {
		t.Errorf("fresh status: %q", b.String())
	}
}
