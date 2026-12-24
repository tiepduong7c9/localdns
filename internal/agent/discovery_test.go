package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// fakeLocator returns a settable address and counts calls.
type fakeLocator struct {
	mu    sync.Mutex
	addr  string
	err   error
	calls int
}

func (f *fakeLocator) set(addr string, err error) {
	f.mu.Lock()
	f.addr, f.err = addr, err
	f.mu.Unlock()
}

func (f *fakeLocator) n() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

func (f *fakeLocator) Locate(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.addr, f.err
}

// countingLocator wraps a Locator and counts calls.
type countingLocator struct {
	Locator
	mu    sync.Mutex
	calls int
}

func (c *countingLocator) Locate(ctx context.Context) (string, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.Locator.Locate(ctx)
}

func (c *countingLocator) n() int { c.mu.Lock(); defer c.mu.Unlock(); return c.calls }

// discoveryMode clears `server` and injects l, with fast rediscovery thresholds.
func discoveryMode(l Locator) agentOpt {
	return func(o *Options) {
		o.Config.Server = ""
		o.Locator = l
		o.RediscoverAfter = 300 * time.Millisecond
		o.RediscoverFailures = 3
		o.DiscoveryMaxBackoff = 300 * time.Millisecond
	}
}

// serveDiscovery runs the server's discovery responder on a loopback port.
func serveDiscovery(t *testing.T, ts *testServer) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ts.srv.ServeDiscovery(ctx, pc, netip.MustParseAddrPort(ts.addr).Port()); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func realLocator(ts *testServer, targets ...netip.AddrPort) *discovery.Locator {
	jt, _ := token.Parse(ts.srv.JoinToken(), token.Join)
	return &discovery.Locator{FP: jt.Fingerprint, Prober: discovery.Prober{
		Targets: targets, Tries: 3, Interval: 100 * time.Millisecond, Wait: 300 * time.Millisecond,
	}}
}

// Discovery over loopback with the real protocol, then a restart that uses
// the remembered address without a discovery round.
func TestDiscoverRememberRestart(t *testing.T) {
	ts := startServer(t, "", "")
	disc := serveDiscovery(t, ts)
	state := t.TempDir()

	l := &countingLocator{Locator: realLocator(ts, disc)}
	a := newAgent(t, ts, state, "alpha", "192.168.1.11", discoveryMode(l)).start(t)
	waitFor(t, 10*time.Second, "registered via discovery", func() bool { return a.Status().Registered })
	st := a.Status()
	if st.Server != ts.addr || st.ServerSource != SourceDiscovered || st.Discovery == nil ||
		st.Discovery.State != DiscFound || st.Discovery.Found != ts.addr || st.Discovery.Rounds != 1 {
		t.Fatalf("status %+v discovery %+v", st, st.Discovery)
	}
	p, err := loadState(filepath.Join(state, StateFile))
	if err != nil || p.Server != ts.addr || p.ServerFP != token.FormatFingerprint(ts.srv.Fingerprint()) {
		t.Fatalf("agent.json %+v %v", p, err)
	}
	if fst, _ := ReadStatus(state); fst.ServerSource != SourceDiscovered || fst.Discovery == nil {
		t.Errorf("status.json %+v", fst)
	}
	a.stop()

	l2 := &countingLocator{Locator: realLocator(ts, disc)}
	b := newAgent(t, ts, state, "alpha", "192.168.1.11", discoveryMode(l2)).start(t)
	waitFor(t, 5*time.Second, "connected to remembered server", func() bool { return b.Status().Connected })
	st = b.Status()
	if st.ServerSource != SourceRemembered || st.Server != ts.addr || st.Discovery.State != DiscRemembered {
		t.Errorf("status %+v discovery %+v", st, st.Discovery)
	}
	if l2.n() != 0 {
		t.Errorf("discovery ran %d times despite a remembered address", l2.n())
	}
}

// A server with another certificate answers discovery; the agent (holding
// the real server's token) never uses it.
func TestDiscoveryRejectsWrongFingerprint(t *testing.T) {
	realSrv := startServer(t, "", "")
	rogue := startServer(t, "", "")
	disc := serveDiscovery(t, rogue)

	l := realLocator(realSrv, disc) // token of the real server
	a := newAgent(t, realSrv, "", "alpha", "192.168.1.11", discoveryMode(l)).start(t)
	waitFor(t, 10*time.Second, "a failed round", func() bool {
		d := a.Status().Discovery
		return d != nil && d.Rounds >= 1 && d.State == DiscFailed
	})
	st := a.Status()
	if st.Registered || st.Server != "" || !strings.Contains(st.Discovery.LastError, "does not match the join token") {
		t.Fatalf("status %+v discovery %+v", st, st.Discovery)
	}
	if n := len(rogue.srv.Registry().Nodes()); n != 0 {
		t.Errorf("rogue got %d registrations", n)
	}
}

// The main node moves to another address (same data dir = same
// certificate). After the rediscovery threshold the agent finds it, keeps
// its node key and saves the new address.
func TestRediscoverySwitchesServer(t *testing.T) {
	dir := t.TempDir()
	ts := startServer(t, dir, "")
	state := t.TempDir()
	l := &fakeLocator{addr: ts.addr}
	a := newAgent(t, ts, state, "alpha", "192.168.1.11", discoveryMode(l)).start(t)
	waitFor(t, 5*time.Second, "registered", func() bool { return a.Status().Registered && a.Status().Connected })
	key := a.st.NodeKey

	ts.stop()
	l.set("", errors.New("nothing answered")) // the first rediscovery rounds fail
	waitFor(t, 10*time.Second, "rediscovery attempted", func() bool {
		d := a.Status().Discovery
		return d.State == DiscRediscovering && d.LastError != ""
	})
	ts2 := startServer(t, dir, "") // new port
	l.set(ts2.addr, nil)
	waitFor(t, 10*time.Second, "switched and connected", func() bool {
		st := a.Status()
		return st.Server == ts2.addr && st.Connected
	})
	st := a.Status()
	if st.ServerSource != SourceDiscovered || st.Discovery.Found != ts2.addr {
		t.Errorf("status %+v discovery %+v", st, st.Discovery)
	}
	a.mu.Lock()
	sameKey := a.st.NodeKey == key
	a.mu.Unlock()
	if !sameKey {
		t.Error("node key changed: the agent registered again instead of reusing its key")
	}
	p, _ := loadState(filepath.Join(state, StateFile))
	if p.Server != ts2.addr {
		t.Errorf("remembered %q, want %q", p.Server, ts2.addr)
	}
	// The map stream follows the new server.
	if _, err := ts2.admin().PutName(tctx(t), "plex", ip("192.168.1.20"), "", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "map from the new server", resolves(a, "plex.lan", "192.168.1.20"))
	waitFor(t, 5*time.Second, "discovery idle again", func() bool { return a.Status().Discovery.State != DiscRediscovering })
}

// Below the thresholds nothing is rediscovered; a configured server never
// uses discovery at all.
func TestRediscoveryThresholds(t *testing.T) {
	ts := startServer(t, "", "")
	state := t.TempDir()
	saveState(filepath.Join(state, StateFile), persisted{Format: stateFormat, NodeID: newNodeID(),
		Server: ts.addr, ServerFP: token.FormatFingerprint(ts.srv.Fingerprint())})
	ts.stop()

	l := &fakeLocator{addr: "127.0.0.1:1"}
	a := newAgent(t, ts, state, "alpha", "192.168.1.11", discoveryMode(l), func(o *Options) {
		o.RediscoverAfter = time.Hour
	}).start(t)
	waitFor(t, 5*time.Second, "unreachable", func() bool { return !a.Status().UnreachableSince.IsZero() })
	time.Sleep(500 * time.Millisecond)
	if l.n() != 0 {
		t.Errorf("rediscovered before the time threshold (%d calls)", l.n())
	}
	if st := a.Status(); st.ServerSource != SourceRemembered {
		t.Errorf("source %q", st.ServerSource)
	}

	c := newAgent(t, ts, "", "gamma", "192.168.1.13").start(t)
	time.Sleep(200 * time.Millisecond)
	if st := c.Status(); st.ServerSource != SourceConfigured || st.Discovery != nil {
		t.Errorf("configured agent: source %q discovery %+v", st.ServerSource, st.Discovery)
	}
}

// A remembered address verified against another certificate (the join
// token changed) is not used: discovery runs.
func TestRememberedNeedsSameFingerprint(t *testing.T) {
	ts := startServer(t, "", "")
	state := t.TempDir()
	saveState(filepath.Join(state, StateFile), persisted{Format: stateFormat, NodeID: newNodeID(),
		Server: "127.0.0.1:1", ServerFP: "someotherfingerprint"})
	l := &fakeLocator{addr: ts.addr}
	a := newAgent(t, ts, state, "alpha", "192.168.1.11", discoveryMode(l)).start(t)
	waitFor(t, 5*time.Second, "registered", func() bool { return a.Status().Registered })
	if l.n() != 1 || a.Status().ServerSource != SourceDiscovered {
		t.Errorf("calls %d source %q", l.n(), a.Status().ServerSource)
	}
}

// A restart with an up-to-date cache gets only 304s from the server; that
// still counts as a sync (status must not claim "serving the cache" forever).
func TestNotModifiedCountsAsSync(t *testing.T) {
	ts := startServer(t, "", "")
	dir := t.TempDir()
	a := newAgent(t, ts, dir, "alpha", "192.168.1.11").start(t)
	waitFor(t, 5*time.Second, "map cached", func() bool { return a.Status().MapVersion > 0 && !a.Status().FromCache })
	time.Sleep(200 * time.Millisecond) // let the map with alpha online settle
	a.stop()

	b := newAgent(t, ts, dir, "alpha", "192.168.1.11", func(o *Options) { o.MapWait = time.Second })
	if !b.Status().FromCache {
		t.Fatal("expected the cache to be loaded")
	}
	b.start(t)
	waitFor(t, 5*time.Second, "confirmed by the server", func() bool {
		st := b.Status()
		return st.Connected && !st.FromCache && !st.LastSync.IsZero()
	})
}
