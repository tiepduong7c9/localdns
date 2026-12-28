package dnsserver

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/server"
)

// Integration: a real main node, a real agent with its responder, all on
// loopback with temp dirs and free ports.

type mainNode struct {
	srv    *server.Server
	addr   string
	dir    string
	cancel context.CancelFunc
	done   chan struct{}
}

func startMainNode(t *testing.T, dir, addr string) *mainNode {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = dir
	cfg.RegisterSelf = false
	cfg.Heartbeat = time.Second
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var ln net.Listener
	for range 50 { // a restarted server's old port may take a moment to free up
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &mainNode{srv: s, addr: ln.Addr().String(), dir: dir, cancel: cancel, done: make(chan struct{})}
	go func() { s.Serve(ctx, ln); close(m.done) }()
	t.Cleanup(m.stop)
	return m
}

func (m *mainNode) stop() {
	if m.cancel != nil {
		m.cancel()
		<-m.done
		m.cancel = nil
	}
}

func (m *mainNode) admin() *client.Client {
	return client.New(m.addr, m.srv.Fingerprint(), m.srv.AdminToken())
}

type runningAgent struct {
	*agent.Agent
	dns    string
	cancel context.CancelFunc
	done   chan struct{}
}

func startAgent(t *testing.T, m *mainNode, stateDir, hostname, ip string) *runningAgent {
	t.Helper()
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.JoinToken, cfg.StateDir = m.addr, m.srv.JoinToken(), stateDir
	cfg.Listen = "127.0.0.1:0"
	var dnsAddr string
	a, err := agent.New(agent.Options{
		Config:          cfg,
		Version:         "test",
		IPSource:        agent.FixedIPSource(netip.MustParseAddr(ip)),
		Hostname:        func() (string, error) { return hostname, nil },
		MinBackoff:      50 * time.Millisecond,
		MaxBackoff:      300 * time.Millisecond,
		IPCheckInterval: 50 * time.Millisecond,
		DNS: func(listen string, src agent.Source) (agent.DNSService, error) {
			s, err := Listen(listen, src, Options{})
			if err == nil {
				dnsAddr = s.Addr()
			}
			return s, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ra := &runningAgent{Agent: a, dns: dnsAddr, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	ra.cancel = cancel
	go func() { a.Run(ctx); close(ra.done) }()
	t.Cleanup(ra.stop)
	return ra
}

func (ra *runningAgent) stop() {
	if ra.cancel != nil {
		ra.cancel()
		<-ra.done
		ra.cancel = nil
	}
}

// lookupA asks the agent's responder; "" means no A answer.
func lookupA(t *testing.T, addr, name string, tcp bool) (string, dnsmessage.RCode) {
	t.Helper()
	r, err := Query(qctx(t), addr, name, dnsmessage.TypeA, tcp)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	for _, rr := range r.Msg.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(a.A).String(), r.Msg.RCode
		}
	}
	return "", r.Msg.RCode
}

// waitTimeout bounds eventually. It is generous because a loaded CI runner
// (go test runs packages in parallel, -race, every state write fsyncs) can
// be many times slower than a laptop, and it returns as soon as the
// condition holds. It stays well below the agent's default long-poll wait
// (55 s): a change notification the agent missed would only show up after
// that poll times out and is repeated, so such a bug still fails here.
const waitTimeout = 20 * time.Second

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > waitTimeout {
			t.Fatalf("timed out after %v waiting for: %s", waitTimeout, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Logf("slow: %s took %v", what, d)
	}
}

// waitSynced waits until the agent has registered and applied a map from
// the server, so a change made afterwards must reach it through the
// long-poll wake-up (not the initial fetch).
func waitSynced(t *testing.T, a *runningAgent) {
	t.Helper()
	eventually(t, "agent registered and synced", func() bool {
		st := a.Status()
		return st.Registered && st.Connected && !st.FromCache && !st.LastSync.IsZero() && st.MapVersion > 0
	})
}

// actx is the context for admin calls to the main node.
func actx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	t.Cleanup(cancel)
	return ctx
}

func TestIntegrationResolveAndPropagate(t *testing.T) {
	m := startMainNode(t, t.TempDir(), "127.0.0.1:0")
	a := startAgent(t, m, t.TempDir(), "alpha", "192.168.1.11")
	b := startAgent(t, m, t.TempDir(), "Beta.local", "192.168.1.12")
	waitSynced(t, a)
	waitSynced(t, b)

	// Each agent resolves the other's name over UDP and TCP.
	eventually(t, "agents see each other", func() bool {
		ip1, _ := lookupA(t, a.dns, "beta.lan", false)
		ip2, _ := lookupA(t, b.dns, "alpha.lan", false)
		return ip1 == "192.168.1.12" && ip2 == "192.168.1.11"
	})
	for _, tcp := range []bool{false, true} {
		if ip, _ := lookupA(t, b.dns, "ALPHA.lan.", tcp); ip != "192.168.1.11" {
			t.Errorf("tcp=%v: alpha.lan = %q", tcp, ip)
		}
	}
	// Outside the suffix: REFUSED. Unknown: NXDOMAIN.
	if _, rc := lookupA(t, a.dns, "example.com", false); rc != dnsmessage.RCodeRefused {
		t.Errorf("example.com: %v", rc)
	}
	if _, rc := lookupA(t, a.dns, "nope.lan", true); rc != dnsmessage.RCodeNameError {
		t.Errorf("nope.lan: %v", rc)
	}

	// A new custom name and a change reach the DNS answers quickly.
	ctx := actx(t)
	if _, err := m.admin().PutName(ctx, "plex", netip.MustParseAddr("192.168.1.20"), "", false); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "plex via DNS", func() bool { ip, _ := lookupA(t, a.dns, "plex.lan", false); return ip == "192.168.1.20" })
	t.Logf("new name answered over DNS after %v", time.Since(start))
	if _, err := m.admin().PutName(ctx, "plex", netip.MustParseAddr("192.168.1.21"), "", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "plex changed", func() bool { ip, _ := lookupA(t, b.dns, "plex.lan", true); return ip == "192.168.1.21" })
	if err := m.admin().DeleteName(ctx, "plex"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "plex gone", func() bool { _, rc := lookupA(t, a.dns, "plex.lan", false); return rc == dnsmessage.RCodeNameError })

	// The responder shows up in the status.
	st := a.Status()
	if st.DNS == nil || !st.DNS.Up || st.DNS.Listen != a.dns || st.DNS.Queries == 0 || st.DNS.Refused != 1 {
		t.Errorf("status DNS = %+v", st.DNS)
	}
	// Counter changes reach status.json soon (IPCheckInterval is 50 ms here),
	// not only every status interval.
	eventually(t, "status.json has the responder and its counters", func() bool {
		fst, err := agent.ReadStatus(st.StateDir)
		return err == nil && fst.DNS != nil && fst.DNS.Up && fst.DNS.Listen == a.dns && fst.DNS.Queries >= st.DNS.Queries
	})

	// Clean stop: the port is released and status.json says down.
	a.stop()
	fst, err := agent.ReadStatus(st.StateDir)
	if err != nil || fst.DNS == nil || fst.DNS.Up {
		t.Errorf("status.json after stop: %+v %v", fst.DNS, err)
	}
	if _, err := Query(qctx(t), a.dns, "beta.lan", dnsmessage.TypeA, true); err == nil {
		t.Error("responder still answers after the agent stopped")
	}
}

func TestIntegrationServerDownServesCache(t *testing.T) {
	m := startMainNode(t, t.TempDir(), "127.0.0.1:0")
	dir := t.TempDir()
	a := startAgent(t, m, dir, "alpha", "192.168.1.11")
	waitSynced(t, a)
	if _, err := m.admin().PutName(actx(t), "nas", netip.MustParseAddr("192.168.1.10"), "", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "nas via DNS", func() bool { ip, _ := lookupA(t, a.dns, "nas.lan", false); return ip == "192.168.1.10" })

	// Main node down: answers keep coming from the in-memory map.
	m.stop()
	eventually(t, "agent sees the server down", func() bool { return !a.Status().Connected })
	if ip, _ := lookupA(t, a.dns, "nas.lan", false); ip != "192.168.1.10" {
		t.Errorf("nas.lan with server down = %q", ip)
	}

	// Agent restart with the server still down: names answer from the disk
	// cache (and the own name from the local IP) right away.
	a.stop()
	a2 := startAgent(t, m, dir, "alpha", "192.168.1.11")
	for name, want := range map[string]string{"nas.lan": "192.168.1.10", "alpha.lan": "192.168.1.11"} {
		if ip, _ := lookupA(t, a2.dns, name, true); ip != want {
			t.Errorf("%s from cache = %q, want %s", name, ip, want)
		}
	}
	if st := a2.Status(); !st.FromCache || st.Connected {
		t.Errorf("status: from_cache=%v connected=%v", st.FromCache, st.Connected)
	}
}

func TestIntegrationBindFailure(t *testing.T) {
	m := startMainNode(t, t.TempDir(), "127.0.0.1:0")
	taken, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	cfg := agent.DefaultConfig()
	cfg.Server, cfg.JoinToken, cfg.StateDir = m.addr, m.srv.JoinToken(), t.TempDir()
	cfg.Listen = taken.Addr().String()
	_, err = agent.New(agent.Options{Config: cfg, DNS: Factory(nil)})
	if err == nil || !strings.Contains(err.Error(), "cannot listen") {
		t.Errorf("New with a taken port: %v", err)
	}
	cfg.Listen = "192.168.1.10:53"
	if _, err := agent.New(agent.Options{Config: cfg, DNS: Factory(nil)}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("non-loopback listen: %v", err)
	}
}
