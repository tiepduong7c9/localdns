package agent

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/join"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func noToken() agentOpt { return func(o *Options) { o.Config.JoinToken = "" } }

// approve runs a join by approval for stateDir against ts (as `localdns
// install` does) and saves the result.
func approve(t *testing.T, ts *testServer, stateDir, hostname, addr, name string) {
	t.Helper()
	id, approved, err := Identity(stateDir)
	if err != nil || approved {
		t.Fatalf("identity: %v approved=%v", err, approved)
	}
	sess, err := join.Start(tctx(t), ts.addr, join.Request{NodeID: id, Hostname: hostname, Name: name, OS: "linux", IP: ip(addr)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.admin().ApproveJoin(tctx(t), sess.Code(), ""); err != nil {
		t.Fatal(err)
	}
	res, err := sess.Wait(tctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveApproval(stateDir, Approval{NodeID: id, Server: sess.Server(), Pin: sess.Pin(), RequestedName: name, Register: res}); err != nil {
		t.Fatal(err)
	}
}

func TestNoTokenNeedsApproval(t *testing.T) {
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.Server = "127.0.0.1:1"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("an empty join_token is valid config: %v", err)
	}
	if _, err := New(Options{Config: cfg}); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("New without token and approval: %v", err)
	}
}

// End to end on loopback: approved → registered and syncing without a join
// token → restart uses the pinned certificate and the remembered address.
func TestApprovedAgentSyncsAndRestarts(t *testing.T) {
	ts := startServer(t, "", "")
	disc := serveDiscovery(t, ts)
	state := t.TempDir()
	approve(t, ts, state, "fedora-vm", "192.168.1.30", "")
	if _, approved, _ := Identity(state); !approved {
		t.Fatal("Identity does not report the approval")
	}
	other := newAgent(t, ts, "", "beta", "192.168.1.12").start(t) // a token-joined node

	// Discovery mode with a locator that has no fingerprint of its own: the
	// agent must not need one (it was remembered with the pin).
	l := &countingLocator{Locator: &discovery.Locator{Prober: discovery.Prober{Targets: nil}}}
	a := newAgent(t, ts, state, "fedora-vm", "192.168.1.30", noToken(), discoveryMode(l)).start(t)
	waitFor(t, 5*time.Second, "approved agent syncs", func() bool {
		return resolves(a, "beta.lan", "192.168.1.12")() && resolves(other, "fedora-vm.lan", "192.168.1.30")()
	})
	st := a.Status()
	if st.Joined != JoinedApproval || !st.Connected || st.Name != "fedora-vm" || st.ServerSource != SourceRemembered {
		t.Fatalf("status = %+v", st)
	}
	if l.n() != 0 {
		t.Errorf("discovery ran %d times despite the remembered address", l.n())
	}
	a.stop()

	b := newAgent(t, ts, state, "fedora-vm", "192.168.1.30", noToken(), discoveryMode(l)).start(t)
	waitFor(t, 5*time.Second, "connected after restart", func() bool { return b.Status().Connected && b.Status().Registered })
	b.stop()

	// Rediscovery accepts only the pinned certificate: the default locator
	// of a token-less agent carries the pin from agent.json.
	c := newAgent(t, ts, state, "fedora-vm", "192.168.1.30", noToken(), func(o *Options) { o.Config.Server = "" })
	loc, ok := c.opts.Locator.(*discovery.Locator)
	if !ok || token.FormatFingerprint(loc.FP) != token.FormatFingerprint(ts.srv.Fingerprint()) {
		t.Fatalf("default locator %+v", c.opts.Locator)
	}
	// …and the real round finds the main node with it.
	loc.Prober = discovery.Prober{Targets: append(loc.Prober.Targets, disc), Tries: 2, Interval: 100 * time.Millisecond, Wait: 300 * time.Millisecond}
	if addr, err := loc.Locate(tctx(t)); err != nil || addr != ts.addr {
		t.Fatalf("locate with the pin: %q %v", addr, err)
	}
	c.closeDNS()
}

// A token-less node whose key the main node forgot cannot register again:
// it says so (join again) and does not hammer the server.
func TestApprovedNodeRemoved(t *testing.T) {
	ts := startServer(t, "", "")
	state := t.TempDir()
	approve(t, ts, state, "gone", "192.168.1.31", "")
	a := newAgent(t, ts, state, "gone", "192.168.1.31", noToken()).start(t)
	waitFor(t, 5*time.Second, "connected", func() bool { return a.Status().Connected })
	if err := ts.admin().DeleteNode(tctx(t), "gone"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "join-again error", func() bool {
		return strings.Contains(a.Status().LastError, "sudo localdns install")
	})
	p, _ := loadState(filepath.Join(state, StateFile))
	if p.NodeKey != "" || p.PinnedFP == "" {
		t.Errorf("agent.json after removal: %+v", p)
	}
}

// A changed name in agent.conf does not drop the key of a token-less node.
func TestApprovedNameChangeKeepsKey(t *testing.T) {
	ts := startServer(t, "", "")
	state := t.TempDir()
	approve(t, ts, state, "box", "192.168.1.32", "")
	a := newAgent(t, ts, state, "box", "192.168.1.32", noToken(), withName("renamed")).start(t)
	waitFor(t, 5*time.Second, "connected with the old key", func() bool { return a.Status().Connected && a.Status().Name == "box" })
}

// An admin rename of a token-less node (empty name in agent.conf) sticks
// across agent restarts: the agent takes the new name from the heartbeat,
// keeps its key and never tries to register again.
func TestApprovedNodeAdminRenamePersists(t *testing.T) {
	ts := startServer(t, "", "")
	state := t.TempDir()
	approve(t, ts, state, "box", "192.168.1.33", "")
	a := newAgent(t, ts, state, "box", "192.168.1.33", noToken()).start(t)
	waitFor(t, 5*time.Second, "connected", func() bool { return a.Status().Connected && a.Status().Name == "box" })
	if _, err := ts.admin().RenameNode(tctx(t), "box", "renamed"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "rename reaches the agent", func() bool { return a.Status().Name == "renamed" })
	a.stop()

	p, _ := loadState(filepath.Join(state, StateFile))
	if p.Name != "renamed" || p.NodeKey == "" {
		t.Fatalf("agent.json after rename: %+v", p)
	}
	b := newAgent(t, ts, state, "box", "192.168.1.33", noToken()).start(t)
	if st := b.Status(); st.Name != "renamed" {
		t.Errorf("name before the first heartbeat: %q", st.Name)
	}
	waitFor(t, 5*time.Second, "connected after restart", func() bool { return b.Status().Connected })
	time.Sleep(300 * time.Millisecond) // a few heartbeats
	st := b.Status()
	if st.Name != "renamed" || st.LastError != "" || !st.Registered {
		t.Fatalf("after restart: %+v", st)
	}
	ns, _ := ts.admin().Nodes(tctx(t))
	if len(ns) != 1 || ns[0].Name != "renamed" || ns[0].Warning != "" {
		t.Fatalf("server nodes: %+v", ns)
	}
	if !resolves(b, "renamed.lan", "192.168.1.33")() {
		t.Error("own new name does not resolve")
	}
}
