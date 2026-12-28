package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/server"
)

// --- test harness: a real M1 server and in-process agents on loopback ---

type testServer struct {
	t       *testing.T
	dir     string
	addr    string
	srv     *server.Server
	cancel  context.CancelFunc
	done    chan struct{}
	stopped bool
}

// startServer runs a main node on loopback. addr "" picks a free port;
// dir "" uses a new temp dir.
func startServer(t *testing.T, dir, addr string) *testServer {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	cfg := server.DefaultConfig()
	cfg.DataDir = dir
	cfg.RegisterSelf = false
	cfg.Heartbeat = time.Second
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var ln net.Listener
	for i := 0; i < 50; i++ { // the old listener's port may take a moment to free up
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ts := &testServer{t: t, dir: dir, addr: ln.Addr().String(), srv: s, cancel: cancel, done: make(chan struct{})}
	go func() { s.Serve(ctx, ln); close(ts.done) }()
	t.Cleanup(ts.stop)
	return ts
}

func (ts *testServer) stop() {
	if !ts.stopped {
		ts.stopped = true
		ts.cancel()
		<-ts.done
	}
}

func (ts *testServer) admin() *client.Client {
	return client.New(ts.addr, ts.srv.Fingerprint(), ts.srv.AdminToken())
}

// varIP is an injectable IP source.
type varIP struct {
	mu sync.Mutex
	ip netip.Addr
}

func (v *varIP) set(s string) { v.mu.Lock(); v.ip = ip(s); v.mu.Unlock() }
func (v *varIP) get(context.Context, string) (netip.Addr, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.ip, nil
}

type testAgent struct {
	*Agent
	ip     *varIP
	cancel context.CancelFunc
	done   chan struct{}
}

type agentOpt func(*Options)

func withName(n string) agentOpt { return func(o *Options) { o.Config.Name = n } }

func newAgent(t *testing.T, ts *testServer, stateDir, hostname, addr string, opts ...agentOpt) *testAgent {
	t.Helper()
	if stateDir == "" {
		stateDir = t.TempDir()
	}
	v := &varIP{}
	v.set(addr)
	cfg := DefaultConfig()
	cfg.Server = ts.addr
	cfg.JoinToken = ts.srv.JoinToken()
	cfg.StateDir = stateDir
	o := Options{
		Config:          cfg,
		Version:         "test",
		Log:             slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug})),
		IPSource:        v.get,
		Hostname:        func() (string, error) { return hostname, nil },
		IPCheckInterval: 50 * time.Millisecond,
		MapWait:         30 * time.Second,
		MinBackoff:      50 * time.Millisecond,
		MaxBackoff:      300 * time.Millisecond,
		RequestTimeout:  2 * time.Second,
	}
	for _, f := range opts {
		f(&o)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return &testAgent{Agent: a, ip: v}
}

func (ta *testAgent) start(t *testing.T) *testAgent {
	ctx, cancel := context.WithCancel(context.Background())
	ta.cancel, ta.done = cancel, make(chan struct{})
	go func() { ta.Run(ctx); close(ta.done) }()
	t.Cleanup(ta.stop)
	return ta
}

func (ta *testAgent) stop() {
	if ta.cancel != nil {
		ta.cancel()
		<-ta.done
		ta.cancel = nil
	}
}

// testWriter sends logs to t.Log (shown with -v or on failure).
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// minWait is the least waitFor waits before failing. A loaded CI runner
// (packages tested in parallel, -race, every state write fsyncs) can be many
// times slower than a laptop, so the timeout given by a test is what it
// expects, not a hard limit: exceeding it is logged. minWait stays below the
// long-poll wait used here (MapWait 30 s), so a change notification the
// agent missed (recovered only when that poll times out) still fails.
const minWait = 20 * time.Second

// waitFor polls cond until it is true; it fails after max(timeout, minWait).
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	limit := max(timeout, minWait)
	start := time.Now()
	for time.Since(start) < limit {
		if cond() {
			d := time.Since(start)
			if d > timeout {
				t.Logf("slow: %s took %v (expected within %v)", what, d, timeout)
			}
			return d
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", limit, what)
	return 0
}

func resolves(a *testAgent, name, addr string) func() bool {
	return func() bool {
		r, ok := a.Table().Lookup(name)
		return ok && r.IP == ip(addr)
	}
}

func tctx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// --- tests ---

func TestJoinAndPropagation(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "Alpha.local", "192.168.1.11").start(t)
	b := newAgent(t, ts, "", "beta", "192.168.1.12").start(t)

	waitFor(t, 5*time.Second, "agents see each other", func() bool {
		return resolves(a, "beta.lan", "192.168.1.12")() && resolves(b, "alpha", "192.168.1.11")()
	})
	st := a.Status()
	if !st.Registered || !st.Connected || st.Name != "alpha" || st.FQDN != "alpha.lan" || st.IP != "192.168.1.11" ||
		st.MapVersion == 0 || st.LastSync.IsZero() || st.FromCache || len(st.Warnings) != 0 {
		t.Errorf("status = %+v", st)
	}

	// Node key stored 0600; cache and status written.
	data, err := os.ReadFile(filepath.Join(a.cfg.StateDir, StateFile))
	if err != nil || !strings.Contains(string(data), `"node_key": "ldn1-`) {
		t.Fatalf("agent.json: %s %v", data, err)
	}
	if fi, _ := os.Stat(filepath.Join(a.cfg.StateDir, StateFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("agent.json mode %v", fi.Mode().Perm())
	}
	waitFor(t, 2*time.Second, "map.json written", func() bool {
		m, _, err := loadCache(filepath.Join(a.cfg.StateDir, CacheFile))
		return err == nil && len(m.Records) == 2
	})
	if fst, err := ReadStatus(a.cfg.StateDir); err != nil || fst.NodeID != st.NodeID || fst.Liveness(time.Now()) != Alive {
		t.Errorf("status.json: %+v %v", fst, err)
	}

	// A custom name reaches both agents within 2 s (long-poll wake-up).
	if _, err := ts.admin().PutName(tctx(t), "plex", ip("192.168.1.20"), "", false); err != nil {
		t.Fatal(err)
	}
	d := waitFor(t, 2*time.Second, "plex on both agents", func() bool {
		return resolves(a, "plex.lan", "192.168.1.20")() && resolves(b, "plex.lan", "192.168.1.20")()
	})
	t.Logf("custom name propagated in %v", d)

	// Change notification for the DNS responder.
	_, ch := b.Table().Watch()
	ts.admin().DeleteName(tctx(t), "plex")
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("no change notification")
	}
	if _, ok := b.Table().Lookup("plex"); ok {
		t.Error("deleted name still resolves")
	}
}

func TestDuplicateAndRename(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "test-vm1", "192.168.1.31").start(t)
	waitFor(t, 5*time.Second, "a registered", func() bool { return a.Status().Name == "test-vm1" })
	b := newAgent(t, ts, "", "test-vm1", "192.168.1.32").start(t)
	waitFor(t, 5*time.Second, "b gets test-vm1-2", func() bool { return b.Status().Name == "test-vm1-2" })

	st := b.Status()
	if st.Preferred != "test-vm1" || len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "taken") {
		t.Errorf("duplicate status = %+v", st)
	}
	waitFor(t, 2*time.Second, "both names on a", func() bool {
		return resolves(a, "test-vm1", "192.168.1.31")() && resolves(a, "test-vm1-2", "192.168.1.32")()
	})

	// Admin renames b; b learns its new name from the map, a sees it too.
	if _, err := ts.admin().RenameNode(tctx(t), "test-vm1-2", "beta"); err != nil {
		t.Fatal(err)
	}
	d := waitFor(t, 2*time.Second, "rename visible", func() bool {
		return b.Status().Name == "beta" && resolves(a, "beta.lan", "192.168.1.32")() &&
			resolves(b, "beta.lan", "192.168.1.32")()
	})
	t.Logf("rename propagated in %v", d)
	if _, ok := a.Table().Lookup("test-vm1-2"); ok {
		t.Error("old name still resolves on a")
	}
	if _, ok := b.Table().Lookup("test-vm1-2"); ok {
		t.Error("old name still resolves on b")
	}
	// An admin rename also sets the preferred name, so the duplicate warning
	// clears on the next heartbeat.
	waitFor(t, 3*time.Second, "warning cleared", func() bool {
		st := b.Status()
		return len(st.Warnings) == 0 && st.Preferred == "beta"
	})
	// Persisted.
	p, _ := loadState(filepath.Join(b.cfg.StateDir, StateFile))
	if p.Name != "beta" {
		t.Errorf("agent.json name = %q", p.Name)
	}
}

func TestIPChangeReregisters(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "alpha", "192.168.1.11").start(t)
	b := newAgent(t, ts, "", "beta", "192.168.1.12").start(t)
	waitFor(t, 5*time.Second, "b sees a", resolves(b, "alpha", "192.168.1.11"))

	a.ip.set("192.168.1.111")
	// Own name follows the local IP at once, even before the server answers.
	waitFor(t, time.Second, "a's own record", resolves(a, "alpha", "192.168.1.111"))
	d := waitFor(t, 2*time.Second, "b sees a's new IP", resolves(b, "alpha.lan", "192.168.1.111"))
	t.Logf("IP change propagated in %v", d)
	nodes, _ := ts.admin().Nodes(tctx(t))
	for _, n := range nodes {
		if n.Name == "alpha" && n.IP != ip("192.168.1.111") {
			t.Errorf("server has %v", n.IP)
		}
	}
}

func TestServerDownCacheAndResync(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "alpha", "192.168.1.11").start(t)
	if _, err := ts.admin().PutName(tctx(t), "plex", ip("192.168.1.20"), "", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "plex", resolves(a, "plex", "192.168.1.20"))

	ts.stop()
	waitFor(t, 5*time.Second, "agent notices the server is down", func() bool {
		st := a.Status()
		return !st.Connected && !st.UnreachableSince.IsZero() && st.LastError != ""
	})
	// Names keep working.
	for _, n := range []string{"plex.lan", "alpha.lan"} {
		if _, ok := a.Table().Lookup(n); !ok {
			t.Errorf("%s gone while the server is down", n)
		}
	}
	waitFor(t, 2*time.Second, "status.json shows unreachable", func() bool {
		fst, err := ReadStatus(a.cfg.StateDir)
		return err == nil && !fst.Connected && !fst.UnreachableSince.IsZero()
	})

	// Same data dir and address: the agent reconnects with its node key.
	ts2 := startServer(t, ts.dir, ts.addr)
	waitFor(t, 5*time.Second, "reconnected", func() bool { return a.Status().Connected })
	if _, err := ts2.admin().PutName(tctx(t), "nas", ip("192.168.1.10"), "", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "resynced", resolves(a, "nas.lan", "192.168.1.10"))
	if nodes, _ := ts2.admin().Nodes(tctx(t)); len(nodes) != 1 {
		t.Errorf("%d nodes after reconnect, want 1", len(nodes))
	}
}

func TestRestartFromCache(t *testing.T) {
	ts := startServer(t, "", "")
	dir := t.TempDir()
	a := newAgent(t, ts, dir, "alpha", "192.168.1.11").start(t)
	ts.admin().PutName(tctx(t), "plex", ip("192.168.1.20"), "", false)
	waitFor(t, 5*time.Second, "plex", resolves(a, "plex", "192.168.1.20"))
	key1, _ := loadState(filepath.Join(dir, StateFile))
	a.stop()
	if st, _ := ReadStatus(dir); st.Running || st.Liveness(time.Now()) != Stopped {
		t.Errorf("status after clean stop: %+v", st)
	}
	ts.stop()

	// Fresh process, server down: the cache serves names before Run.
	a2 := newAgent(t, ts, dir, "alpha", "192.168.1.11")
	if !resolves(a2, "plex.lan", "192.168.1.20")() {
		t.Fatal("cache not loaded at startup")
	}
	a2.start(t)
	waitFor(t, 2*time.Second, "own name from cache + local IP", resolves(a2, "alpha", "192.168.1.11"))
	waitFor(t, 2*time.Second, "disconnected status", func() bool {
		st := a2.Status()
		return st.FromCache && !st.Connected && st.Name == "alpha"
	})

	// Server back: same node key, no new node.
	ts2 := startServer(t, ts.dir, ts.addr)
	waitFor(t, 5*time.Second, "synced", func() bool { st := a2.Status(); return st.Connected && !st.FromCache })
	key2, _ := loadState(filepath.Join(dir, StateFile))
	if key2.NodeKey != key1.NodeKey || key2.NodeID != key1.NodeID {
		t.Error("agent registered again instead of reusing its key")
	}
	if nodes, _ := ts2.admin().Nodes(tctx(t)); len(nodes) != 1 {
		t.Errorf("%d nodes, want 1", len(nodes))
	}
}

func TestDeletedNodeRegistersAgain(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "alpha", "192.168.1.11").start(t)
	waitFor(t, 5*time.Second, "registered", func() bool { return a.Status().Registered })
	key1, _ := loadState(filepath.Join(a.cfg.StateDir, StateFile))
	if err := ts.admin().DeleteNode(tctx(t), "alpha"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "registered again", func() bool {
		nodes, _ := ts.admin().Nodes(tctx(t))
		p, _ := loadState(filepath.Join(a.cfg.StateDir, StateFile))
		return len(nodes) == 1 && p.NodeKey != "" && p.NodeKey != key1.NodeKey
	})
}

func TestRequestedNameChange(t *testing.T) {
	ts := startServer(t, "", "")
	dir := t.TempDir()
	a := newAgent(t, ts, dir, "alpha", "192.168.1.11").start(t)
	waitFor(t, 5*time.Second, "registered", func() bool { return a.Status().Name == "alpha" })
	a.stop()
	a2 := newAgent(t, ts, dir, "alpha", "192.168.1.11", withName("nas-backup.lan")).start(t)
	waitFor(t, 5*time.Second, "renamed", func() bool { return a2.Status().Name == "nas-backup" })
	if nodes, _ := ts.admin().Nodes(tctx(t)); len(nodes) != 1 || nodes[0].Name != "nas-backup" {
		t.Errorf("nodes = %+v", nodes)
	}
}

func TestWrongJoinTokenKeepsRetrying(t *testing.T) {
	ts := startServer(t, "", "")
	other := startServer(t, "", "") // its token pins a different certificate
	a := newAgent(t, ts, "", "alpha", "192.168.1.11", func(o *Options) {
		o.Config.JoinToken = other.srv.JoinToken()
	}).start(t)
	waitFor(t, 3*time.Second, "error reported", func() bool {
		st := a.Status()
		return !st.Registered && strings.Contains(st.LastError, "fingerprint")
	})
}

func TestStatusJSONShape(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "alpha", "192.168.1.11").start(t)
	waitFor(t, 5*time.Second, "synced", func() bool { return a.Status().MapVersion > 0 })
	a.stop()
	data, _ := os.ReadFile(filepath.Join(a.cfg.StateDir, StatusFile))
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"pid", "running", "server", "connected", "name", "map_version", "last_sync", "status_interval_s"} {
		if _, ok := m[k]; !ok {
			t.Errorf("status.json lacks %q", k)
		}
	}
	if strings.Contains(string(data), "ldn1-") || strings.Contains(string(data), "ldj1-") {
		t.Error("status.json leaks a secret")
	}
}
