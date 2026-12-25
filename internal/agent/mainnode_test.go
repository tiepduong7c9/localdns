package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/server"
)

// startSelfServer runs a main node with register_self (self_ip
// 192.168.1.220) on loopback, so every in-process agent is "on the main node".
func startSelfServer(t *testing.T, dir, selfName string) *testServer {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = dir
	cfg.SelfName, cfg.SelfIP = selfName, "192.168.1.220"
	cfg.Heartbeat = time.Second
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ts := &testServer{t: t, dir: dir, addr: ln.Addr().String(), srv: s, cancel: cancel, done: make(chan struct{})}
	go func() { s.Serve(ctx, ln); close(ts.done) }()
	t.Cleanup(ts.stop)
	return ts
}

func TestAgentOnMainNode(t *testing.T) {
	dir, stateDir := t.TempDir(), t.TempDir()
	ts := startSelfServer(t, dir, "hub")
	// Hostname "localdns" is reserved and the detected IP is another
	// interface's: neither matters once linked.
	a := newAgent(t, ts, stateDir, "localdns", "10.0.0.5").start(t)
	waitFor(t, 5*time.Second, "linked to the self record", func() bool {
		st := a.Status()
		return st.MainNode && st.Name == "hub" && st.IP == "192.168.1.220" && st.MapVersion > 0
	})
	if st := a.Status(); len(st.Warnings) != 0 || st.FQDN != "hub.lan" {
		t.Errorf("status %+v", st)
	}
	waitFor(t, 2*time.Second, "own name resolves to self_ip", resolves(a, "hub", "192.168.1.220"))
	if snap := a.Table().Snapshot(); len(snap.Records) != 1 {
		t.Errorf("records %+v, want only hub", snap.Records)
	}
	nodes, err := ts.admin().Nodes(tctx(t))
	if err != nil || len(nodes) != 1 || !nodes[0].Self || !nodes[0].Agent || nodes[0].ID != a.Status().NodeID {
		t.Fatalf("nodes %+v %v", nodes, err)
	}
	data, _ := os.ReadFile(filepath.Join(stateDir, StateFile))
	if !strings.Contains(string(data), `"main_node": true`) || !strings.Contains(string(data), `"main_ip": "192.168.1.220"`) {
		t.Errorf("agent.json lacks the link: %s", data)
	}

	// The main node restarts with a new self_name: same record, renamed;
	// the agent follows (its node ID is the record's).
	ts.stop()
	ts2 := startSelfServer(t, dir, "gateway")
	a.switchServer(ts2.addr)
	waitFor(t, 5*time.Second, "rename reaches the agent", func() bool {
		st := a.Status()
		return st.Name == "gateway" && st.MainNode && resolves(a, "gateway.lan", "192.168.1.220")()
	})
	if _, ok := a.Table().Lookup("hub"); ok {
		t.Error("old name still resolves")
	}
	a.stop()

	// Offline restart: the own record keeps the server's IP, not the detected one.
	ts2.stop()
	b := newAgent(t, ts2, stateDir, "localdns", "10.0.0.5")
	b.checkIP(context.Background())
	if r, ok := b.Table().Lookup("gateway"); !ok || r.IP != ip("192.168.1.220") {
		t.Errorf("offline own record %+v %v", r, ok)
	}
	b.closeDNS()

	// Uninstall deregisters: the main node keeps its name.
	ts3 := startSelfServer(t, dir, "gateway")
	cfg := a.cfg
	cfg.Server = ts3.addr
	if reg, err := Deregister(tctx(t), cfg); !reg || err != nil {
		t.Fatalf("deregister: %v %v", reg, err)
	}
	nodes, err = ts3.admin().Nodes(tctx(t))
	if err != nil || len(nodes) != 1 || nodes[0].Name != "gateway" || nodes[0].Agent {
		t.Fatalf("after deregister: %+v %v", nodes, err)
	}
}
