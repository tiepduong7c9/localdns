package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/sysdns"
)

// recRunner records commands and succeeds (scutil "show" returns nothing).
type recRunner struct {
	mu    sync.Mutex
	calls []string
}

func (r *recRunner) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	parts := append([]string{name}, args...)
	if stdin != "" {
		parts = append(parts, strings.ReplaceAll(stdin, "\n", ";"))
	}
	r.calls = append(r.calls, strings.Join(parts, " "))
	return "", nil
}

func (r *recRunner) has(prefix string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func fakeRoot(t *testing.T) string {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/hosts"), []byte("127.0.0.1 localhost\n"), 0o644)
	return root
}

func withOS(env sysdns.Env, mode string, keep bool) agentOpt {
	return func(o *Options) {
		o.OS = &env
		o.Config.Mode = mode
		o.Config.KeepHostsOnStop = keep
		o.OSCheckInterval = 100 * time.Millisecond
	}
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func TestHostsModeFollowsMap(t *testing.T) {
	ts := startServer(t, "", "")
	root := fakeRoot(t)
	hosts := filepath.Join(root, "etc/hosts")
	a := newAgent(t, ts, "", "alpha", "192.168.1.11", withOS(sysdns.Env{Root: root, GOOS: "linux"}, ModeAuto, false)).start(t)
	newAgent(t, ts, "", "beta", "192.168.1.12").start(t)

	waitFor(t, 5*time.Second, "both names in the hosts block", func() bool {
		h := readFile(hosts)
		return strings.Contains(h, "192.168.1.11    alpha.lan alpha\n") && strings.Contains(h, "192.168.1.12    beta.lan beta\n")
	})
	if _, err := ts.admin().PutName(tctx(t), "plex", ip("192.168.1.20"), "", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "custom name in the hosts block", func() bool {
		return strings.Contains(readFile(hosts), "plex.lan plex")
	})
	waitFor(t, 3*time.Second, "status shows hosts mode healthy", func() bool {
		st, err := ReadStatus(a.cfg.StateDir)
		return err == nil && st.OS != nil && st.OS.Backend == sysdns.BackendHosts && st.OS.Healthy
	})
	// Someone deletes the block: the periodic check puts it back.
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	waitFor(t, 3*time.Second, "block restored", func() bool { return strings.Contains(readFile(hosts), "alpha.lan") })

	a.stop()
	if h := readFile(hosts); h != "127.0.0.1 localhost\n" {
		t.Errorf("hosts after clean stop: %q", h)
	}
	st, _ := ReadStatus(a.cfg.StateDir)
	if st.OS == nil || st.OS.Applied || len(st.OS.Changes) != 0 {
		t.Errorf("final status %+v", st.OS)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.StateDir, sysdns.AppliedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("applied.json left after a clean stop")
	}
}

func TestHostsKeptOnStopAndAfterCrash(t *testing.T) {
	ts := startServer(t, "", "")
	root := fakeRoot(t)
	hosts := filepath.Join(root, "etc/hosts")
	state := t.TempDir()
	env := sysdns.Env{Root: root, GOOS: "linux"}
	a := newAgent(t, ts, state, "alpha", "192.168.1.11", withOS(env, ModeHosts, true)).start(t)
	waitFor(t, 5*time.Second, "block written", func() bool { return strings.Contains(readFile(hosts), "alpha.lan") })
	a.stop()
	if !strings.Contains(readFile(hosts), "alpha.lan") {
		t.Fatal("keep_hosts_on_stop: block removed")
	}
	// Next start in another mode removes the kept block (reconcile).
	newAgent(t, ts, state, "alpha", "192.168.1.11", withOS(env, ModeOff, false)).start(t)
	waitFor(t, 3*time.Second, "kept block removed by mode off", func() bool {
		return !strings.Contains(readFile(hosts), "localdns")
	})
}

func TestMacOSResolverAppliedAndRemoved(t *testing.T) {
	ts := startServer(t, "", "")
	root := fakeRoot(t)
	run := &recRunner{}
	env := sysdns.Env{Root: root, GOOS: "darwin", Run: run}
	a := newAgent(t, ts, "", "alpha", "192.168.1.11", withOS(env, ModeAuto, false), func(o *Options) {
		o.Config.Listen = "127.0.0.1:5399" // the resolver file must carry the real port
	}).start(t)
	resolver := filepath.Join(root, "etc/resolver/lan")
	waitFor(t, 3*time.Second, "resolver file and dynamic store", func() bool {
		return strings.Contains(readFile(resolver), "port 5399\n") &&
			run.has("scutil d.init;d.add ServerAddresses * 127.0.0.1;d.add ServerPort # 5399;")
	})
	a.stop()
	if _, err := os.Stat(resolver); !errors.Is(err, os.ErrNotExist) {
		t.Error("resolver file left after stop")
	}
	if !run.has("scutil remove " + sysdns.ScutilKey) {
		t.Error("dynamic store key not removed")
	}
}

// M3 open item: a start that fails (responder bind, OS integration) must not
// leave a new node identity behind.
func TestFailedStartCreatesNoIdentity(t *testing.T) {
	ts := startServer(t, "", "")
	state := t.TempDir()
	cfg := DefaultConfig()
	cfg.Server, cfg.JoinToken, cfg.StateDir = ts.addr, ts.srv.JoinToken(), state
	_, err := New(Options{Config: cfg, DNS: func(string, Source) (DNSService, error) {
		return nil, errors.New("bind: address already in use")
	}})
	if err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(state, StateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("agent.json created by a failed start: %v", err)
	}
	// Same for an OS integration that cannot work here.
	cfg.Mode = ModeResolver
	if _, err := New(Options{Config: cfg, OS: &sysdns.Env{Root: fakeRoot(t), GOOS: "linux"}}); err == nil {
		t.Fatal("resolver mode without systemd-resolved accepted")
	}
	if _, err := os.Stat(filepath.Join(state, StateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("agent.json created by a failed start")
	}
}

func TestDeregister(t *testing.T) {
	ts := startServer(t, "", "")
	a := newAgent(t, ts, "", "alpha", "192.168.1.11").start(t)
	waitFor(t, 5*time.Second, "registered", func() bool { return a.Status().Registered })
	a.stop()
	reg, err := Deregister(tctx(t), a.cfg)
	if err != nil || !reg {
		t.Fatal(reg, err)
	}
	nodes, _ := ts.admin().Nodes(tctx(t))
	if len(nodes) != 0 {
		t.Errorf("node still registered: %+v", nodes)
	}
	st, _ := loadState(filepath.Join(a.cfg.StateDir, StateFile))
	if st.NodeKey != "" || st.NodeID == "" {
		t.Errorf("agent.json after deregister: %+v", st)
	}
	if reg, err := Deregister(tctx(t), a.cfg); reg || err != nil {
		t.Errorf("second deregister: %v %v", reg, err)
	}
}

func TestFormatConfigRoundTrip(t *testing.T) {
	c := DefaultConfig()
	c.Server, c.JoinToken, c.Name, c.Mode = "192.168.1.10:7053", joinToken(), "my-mac", ModeHosts
	c.IP, c.Listen, c.Heartbeat, c.KeepHostsOnStop = "192.168.1.5", "127.0.0.1:5335", 10*time.Second, true
	c.StateDir, c.SearchFirst = "/tmp/x y", false
	p := filepath.Join(t.TempDir(), "agent.conf")
	os.WriteFile(p, []byte(FormatConfig(c)), 0o600)
	got := DefaultConfig()
	if err := LoadConfigFile(p, &got); err != nil {
		t.Fatal(err)
	}
	if got != c {
		t.Errorf("round trip:\n got %+v\nwant %+v\n%s", got, c, FormatConfig(c))
	}
}
