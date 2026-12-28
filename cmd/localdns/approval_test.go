package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/join"
	"github.com/tiepduong7c9/localdns/internal/server"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// syncBuffer is a bytes.Buffer safe for a writer and a reader goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// confirmWith makes the approval confirmation read answer (instead of /dev/tty).
func confirmWith(t *testing.T, answer string) {
	t.Helper()
	old := openConfirm
	t.Cleanup(func() { openConfirm = old })
	openConfirm = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(answer)), nil }
}

func adminFor(t *testing.T, addr, dir string) *client.Client {
	t.Helper()
	tok, err := server.ReadTokenFile(filepath.Join(dir, server.AdminTokenFile), token.Admin)
	if err != nil {
		t.Fatal(err)
	}
	return client.New(addr, tok.Fingerprint, tok.String())
}

func testCtx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}

// waitPending waits until the main node lists n requests.
func waitPending(t *testing.T, c *client.Client, n int) []string {
	t.Helper()
	for range 200 {
		js, err := c.Joins(testCtx(t))
		if err == nil && len(js) == n {
			var codes []string
			for _, j := range js {
				codes = append(codes, j.Code)
			}
			return codes
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("no %d pending requests", n)
	return nil
}

// startPlainServer runs a main node without its own record, so requests
// from loopback are not linked to it (startServer's "nas").
func startPlainServer(t *testing.T) (addr, dataDir string) {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RegisterSelf = false
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), cfg.DataDir
}

func TestCLIPendingApproveDeny(t *testing.T) {
	addr, dir := startPlainServer(t)
	common := []string{"--server", addr, "--data-dir", dir}
	out, _, code := runCLI(t, append([]string{"pending"}, common...)...)
	if code != 0 || !strings.Contains(out, "No join requests are waiting.") {
		t.Fatalf("empty pending: %d %q", code, out)
	}
	req := join.Request{NodeID: strings.Repeat("1", 32), Hostname: "fedora-vm", Name: "fedora", OS: "linux", IP: netip.MustParseAddr("192.168.1.50")}
	s1, err := join.Start(testCtx(t), addr, req)
	if err != nil {
		t.Fatal(err)
	}
	req.NodeID, req.Hostname, req.Name = strings.Repeat("2", 32), "intruder", ""
	s2, err := join.Start(testCtx(t), addr, req)
	if err != nil {
		t.Fatal(err)
	}
	out, _, code = runCLI(t, append([]string{"pending"}, common...)...)
	for _, w := range []string{"CODE", join.FormatCode(s1.Code()), "fedora", "fedora-vm", "192.168.1.50", "127.0.0.1",
		"asks for another IP than it connects from", join.FormatCode(s2.Code()), "intruder", "localdns approve <code>"} {
		if !strings.Contains(out, w) {
			t.Errorf("pending lacks %q:\n%s", w, out)
		}
	}
	out, errOut, code := runCLI(t, append([]string{"approve", join.FormatCode(s1.Code()), "--name", "lab"}, common...)...)
	if code != 0 || !strings.Contains(out, "Approved "+join.FormatCode(s1.Code())+": lab.lan → 192.168.1.50") {
		t.Fatalf("approve: %d %q %q", code, out, errOut)
	}
	out, _, code = runCLI(t, append([]string{"deny", s2.Code()}, common...)...)
	if code != 0 || !strings.Contains(out, "Denied the join request "+join.FormatCode(s2.Code())) {
		t.Fatalf("deny: %d %q", code, out)
	}
	if _, err := s2.Wait(testCtx(t)); !errors.Is(err, join.ErrDenied) {
		t.Fatalf("denied agent: %v", err)
	}
	_, errOut, code = runCLI(t, append([]string{"approve", s2.Code()}, common...)...)
	if code != 1 || !strings.Contains(errOut, "already denied") {
		t.Errorf("approve a denied request: %d %q", code, errOut)
	}
	_, errOut, code = runCLI(t, append([]string{"approve", "12-34"}, common...)...)
	if code != 2 || !strings.Contains(errOut, "not a 6-digit code") {
		t.Errorf("bad code: %d %q", code, errOut)
	}
	if _, _, code = runCLI(t, append([]string{"approve"}, common...)...); code != 2 {
		t.Errorf("approve without code: %d", code)
	}

	// The main node's status shows the decisions.
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
	out, _, _ = runCLI(t, append([]string{"status"}, common...)...)
	for _, w := range []string{"join by approval: on, none waiting", "recent joins (last 24 h):", "approved", "lab (hostname fedora-vm) from 127.0.0.1", "denied"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}
}

// fastInstall: "root" with a system root and state dir of its own (an
// installed service must not leak into other tests), short start wait.
func fastInstall(t *testing.T) {
	asRoot(t)
	oldRoot, oldConf := sysRoot, agentConfigPath
	sysRoot = t.TempDir()
	os.MkdirAll(filepath.Join(sysRoot, "etc"), 0o755)
	os.MkdirAll(filepath.Join(sysRoot, "run/systemd/system"), 0o755)
	agentConfigPath = filepath.Join(sysRoot, agent.DefaultConfigPath)
	t.Cleanup(func() { sysRoot, agentConfigPath = oldRoot, oldConf })
	oldWait := startWait
	startWait = 50 * time.Millisecond
	t.Cleanup(func() { startWait = oldWait })
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
}

// `localdns install --approve`: the code is shown, the admin approves it,
// and only then is the agent installed, without a join token.
func TestInstallByApproval(t *testing.T) {
	confirmWith(t, "y\n")
	fastInstall(t)
	addr, dir := startPlainServer(t)
	conf := filepath.Join(t.TempDir(), "agent.conf")
	var out syncBuffer
	errc := make(chan error, 1)
	go func() {
		errc <- cmdInstall([]string{"--config", conf, "--server", addr, "--name", "lab", "--ip", "192.168.1.60", "--mode", "off", "--approve"}, &out)
	}()
	admin := adminFor(t, addr, dir)
	codes := waitPending(t, admin, 1)
	waitFor := func(what string) {
		for range 200 {
			if strings.Contains(out.String(), what) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("output lacks %q:\n%s", what, out.String())
	}
	waitFor("Waiting for approval on the main node. Code: " + join.FormatCode(codes[0]))
	waitFor("Approve it on the main node with: localdns approve " + codes[0] + " — then answer y here.")
	if fileExists(filepath.Join(sysRoot, conf)) {
		t.Fatal("agent.conf written before the approval")
	}
	if _, _, code := runCLI(t, "approve", codes[0], "--server", addr, "--data-dir", dir); code != 0 {
		t.Fatal("approve failed")
	}
	if err := <-errc; err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	for _, w := range []string{"Did you approve code " + join.FormatCode(codes[0]) + " on your main node? [y/N]", "Approved as lab.lan. Installing…", "Installing the localdns agent:"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out.String())
		}
	}
	data, _ := os.ReadFile(filepath.Join(sysRoot, conf))
	if !regexp.MustCompile(`(?m)^join_token\s+= ""$`).Match(data) || !strings.Contains(string(data), "joined by approval") {
		t.Errorf("agent.conf:\n%s", data)
	}
	stateDir := os.Getenv("LOCALDNS_STATE_DIR")
	if _, approved, err := agent.Identity(stateDir); err != nil || !approved {
		t.Fatalf("agent.json not approved: %v", err)
	}
	st, _ := os.ReadFile(filepath.Join(stateDir, agent.StateFile))
	_, fpDir := startServerFP(t, dir)
	if !strings.Contains(string(st), `"pinned_fp": "`+fpDir+`"`) {
		t.Errorf("agent.json lacks the pin %s:\n%s", fpDir, st)
	}

	// The installed config starts an agent that syncs with the pin alone.
	cfg := agent.DefaultConfig()
	if err := agent.LoadConfigFile(filepath.Join(sysRoot, conf), &cfg); err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(agent.Options{Config: cfg, Version: "test"})
	if err != nil {
		t.Fatalf("agent from the installed config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	for i := 0; i < 300 && !a.Status().Connected; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if s := a.Status(); !s.Connected || s.Name != "lab" || s.Joined != agent.JoinedApproval {
		t.Errorf("agent status %+v", s)
	}
	cancel()
	<-done

	// Re-installing (upgrade) does not ask again.
	out = syncBuffer{}
	if err := cmdInstall([]string{"--config", filepath.Join(sysRoot, conf), "--mode", "off"}, &out); err != nil {
		t.Fatalf("re-install: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "Waiting for approval") {
		t.Errorf("re-install asked for approval again:\n%s", out.String())
	}
}

// startServerFP returns the fingerprint text of the server in dir.
func startServerFP(t *testing.T, dir string) (string, string) {
	tok, err := server.ReadTokenFile(filepath.Join(dir, server.JoinTokenFile), token.Join)
	if err != nil {
		t.Fatal(err)
	}
	return tok.String(), token.FormatFingerprint(tok.Fingerprint)
}

func TestInstallApprovalCancelAndDeny(t *testing.T) {
	confirmWith(t, "y\n")
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
	addr, dir := startServer(t)
	admin := adminFor(t, addr, dir)
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.IP = addr, "192.168.1.61"

	// Ctrl-C while waiting: the request is withdrawn, nothing saved.
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	var out syncBuffer
	go func() { errc <- approveJoinCtx(ctx, &out, cfg) }()
	waitPending(t, admin, 1)
	cancel()
	if err := <-errc; !errors.Is(err, errCancelled) {
		t.Fatalf("cancel: %v", err)
	}
	waitPending(t, admin, 0)
	if _, approved, _ := agent.Identity(cfg.StateDir); approved {
		t.Fatal("cancelled join saved credentials")
	}

	// Denied: a clear error, nothing saved.
	go func() { errc <- approveJoinCtx(context.Background(), &out, cfg) }()
	codes := waitPending(t, admin, 1)
	if err := admin.DenyJoin(testCtx(t), codes[0]); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; !errors.Is(err, join.ErrDenied) {
		t.Fatalf("deny: %v", err)
	}
	if _, approved, _ := agent.Identity(cfg.StateDir); approved {
		t.Fatal("denied join saved credentials")
	}
}

// Discovery without a token finds the one main node; its code is shown.
func TestInstallApprovalDiscovers(t *testing.T) {
	confirmWith(t, "y\n")
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
	disc, _ := startDiscoveryServer(t)
	old := joinProber
	t.Cleanup(func() { joinProber = old })
	joinProber = func(int) discovery.Prober {
		return discovery.Prober{Targets: []netip.AddrPort{netip.MustParseAddrPort(disc)}, Tries: 2, Interval: 50 * time.Millisecond, Wait: 200 * time.Millisecond}
	}
	cfg := agent.DefaultConfig()
	cfg.IP = "192.168.1.62"
	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- approveJoinCtx(ctx, &out, cfg) }()
	for i := 0; i < 300 && !strings.Contains(out.String(), "Code:"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-errc
	if !strings.Contains(out.String(), "Found a main node at 127.0.0.1:") || !strings.Contains(out.String(), "Code: ") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestInstallWithoutTokenOrTerminal(t *testing.T) {
	fastInstall(t)
	old := stdinIsTerminal
	t.Cleanup(func() { stdinIsTerminal = old })
	stdinIsTerminal = func() bool { return false }
	conf := filepath.Join(t.TempDir(), "agent.conf")
	_, errOut, code := runCLI(t, "install", "--config", conf, "--server", "192.168.1.10")
	if code != 1 || !strings.Contains(errOut, "no terminal to show an approval code on") || !strings.Contains(errOut, "--join-token") {
		t.Errorf("no token, no terminal: %d %q", code, errOut)
	}
	if fileExists(conf) {
		t.Error("config written")
	}
	_, errOut, code = runCLI(t, "install", "--config", conf, "--approve", "--join-token", testJoinToken())
	if code != 2 || !strings.Contains(errOut, "either --join-token or --approve") {
		t.Errorf("both: %d %q", code, errOut)
	}
}

func TestDiscoverAny(t *testing.T) {
	disc, s := startDiscoveryServer(t)
	noConf := filepath.Join(t.TempDir(), "none.conf")
	out, errOut, code := runCLI(t, "discover", "--any", "--config", noConf, "--target", disc, "--wait", "400ms", "--join-token", testJoinToken())
	if code != 0 || !strings.Contains(out, "← chosen") || !strings.Contains(out, token.FormatFingerprint(s.Fingerprint())) || !strings.Contains(out, "--any") {
		t.Errorf("discover --any: %d %q\n%s", code, errOut, out)
	}
}

// `localdns join`: the approval step alone, into a state dir (no root).
func TestCLIJoin(t *testing.T) {
	confirmWith(t, "y\n")
	addr, dir := startPlainServer(t)
	state := t.TempDir()
	var out syncBuffer
	errc := make(chan error, 1)
	go func() {
		errc <- cmdJoin([]string{"--state-dir", state, "--server", addr, "--ip", "192.168.1.63"}, &out)
	}()
	codes := waitPending(t, adminFor(t, addr, dir), 1)
	if _, err := adminFor(t, addr, dir).ApproveJoin(testCtx(t), codes[0], "joined"); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("join: %v\n%s", err, out.String())
	}
	if _, approved, _ := agent.Identity(state); !approved {
		t.Fatal("not saved")
	}
	_, errOut, code := runCLI(t, "join", "--state-dir", state, "--server", addr)
	if code != 1 || !strings.Contains(errOut, "already holds an approved node key") {
		t.Errorf("second join: %d %q", code, errOut)
	}
}

// Answering anything but y/yes: nothing pinned or saved, the node record
// the main node created is removed again, and the user is warned.
func TestInstallApprovalNotConfirmed(t *testing.T) {
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
	addr, dir := startPlainServer(t)
	admin := adminFor(t, addr, dir)
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.IP = addr, "192.168.1.64"
	for _, answer := range []string{"n\n", "\n", "yep\n", ""} {
		confirmWith(t, answer)
		var out syncBuffer
		errc := make(chan error, 1)
		go func() { errc <- approveJoinCtx(context.Background(), &out, cfg) }()
		codes := waitPending(t, admin, 1)
		if _, err := admin.ApproveJoin(testCtx(t), codes[0], ""); err != nil {
			t.Fatal(err)
		}
		if err := <-errc; !errors.Is(err, errNotConfirmed) {
			t.Fatalf("answer %q: %v\n%s", answer, err, out.String())
		}
		if _, approved, _ := agent.Identity(cfg.StateDir); approved || fileExists(filepath.Join(cfg.StateDir, agent.StateFile)) {
			t.Fatalf("answer %q: agent.json written", answer)
		}
		if ns, _ := admin.Nodes(testCtx(t)); len(ns) != 0 {
			t.Fatalf("answer %q: node left registered: %+v", answer, ns)
		}
		if !strings.Contains(out.String(), "may have been talking to a\nfake main node") {
			t.Errorf("answer %q: no warning:\n%s", answer, out.String())
		}
	}
	confirmWith(t, "YES\n")
	errc := make(chan error, 1)
	go func() { errc <- approveJoinCtx(context.Background(), io.Discard, cfg) }()
	codes := waitPending(t, admin, 1)
	admin.ApproveJoin(testCtx(t), codes[0], "")
	if err := <-errc; err != nil {
		t.Fatalf("YES: %v", err)
	}
}

// No terminal to confirm on: refused before any request is sent.
func TestInstallApprovalNeedsTerminal(t *testing.T) {
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
	addr, dir := startPlainServer(t)
	old := openConfirm
	t.Cleanup(func() { openConfirm = old })
	openConfirm = func() (io.ReadCloser, error) { return nil, errors.New("no tty") }
	cfg := agent.DefaultConfig()
	cfg.Server = addr
	err := approveJoinCtx(context.Background(), io.Discard, cfg)
	if err == nil || !strings.Contains(err.Error(), "needs a terminal") {
		t.Fatalf("err = %v", err)
	}
	if js, _ := adminFor(t, addr, dir).Joins(testCtx(t)); len(js) != 0 {
		t.Fatalf("request sent: %+v", js)
	}
}

// A fake main node runs the protocol honestly with its own certificate and
// "approves" at once. The user, who approved nothing, answers n: nothing
// is pinned or saved, and the warning names the certificate it saw.
func TestFakeMainNodeAutoApproveRejected(t *testing.T) {
	t.Setenv("LOCALDNS_STATE_DIR", t.TempDir())
	nS := join.NewNonce()
	var mu sync.Mutex
	deregistered := false
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(api.JoinStarted{RequestID: "fake", ServerCommit: hex.EncodeToString(join.ServerCommit(nS)), Expires: time.Now().Add(time.Minute)})
	})
	mux.HandleFunc("POST /v1/join/reveal", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.JoinRevealed{ServerNonce: hex.EncodeToString(nS)})
	})
	mux.HandleFunc("GET /v1/join/status", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.JoinStatus{State: api.JoinApproved, Register: &api.RegisterResponse{
			NodeKey: token.New(token.Node, nil).String(), Name: "victim", FQDN: "victim.lan"}})
	})
	mux.HandleFunc("DELETE /v1/nodes/self", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deregistered = true
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	certPEM, keyPEM, err := certs.Generate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := tls.X509KeyPair(certPEM, keyPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", certs.ServerConfig(cert))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: mux}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })

	confirmWith(t, "n\n")
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.IP = ln.Addr().String(), "192.168.1.65"
	var out syncBuffer
	err = approveJoinCtx(context.Background(), &out, cfg)
	if !errors.Is(err, errNotConfirmed) {
		t.Fatalf("err = %v\n%s", err, out.String())
	}
	fakeFP := token.FormatFingerprint(token.Fingerprint(cert.Certificate[0]))
	for _, w := range []string{"Approved by the main node. Did you approve code", "Not confirmed: nothing was pinned, saved or installed.",
		"fake main node at " + ln.Addr().String() + " (certificate fingerprint " + fakeFP + ")"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out.String())
		}
	}
	if strings.Contains(out.String(), "Installing") {
		t.Errorf("went on installing:\n%s", out.String())
	}
	if fileExists(filepath.Join(cfg.StateDir, agent.StateFile)) {
		t.Fatal("agent.json written: the fake certificate was pinned")
	}
	mu.Lock()
	defer mu.Unlock()
	if !deregistered {
		t.Error("the unconfirmed node key was not discarded")
	}
}
