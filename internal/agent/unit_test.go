package agent

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/service"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func testMap(version int64, recs ...api.Record) *api.Map {
	return &api.Map{Epoch: "e1", Version: version, Suffix: "lan", TTL: 10, Records: recs}
}

func rec(name, addr, node string) api.Record {
	src := api.SourceManual
	if node != "" {
		src = api.SourceAuto
	}
	return api.Record{Name: name, IP: ip(addr), Source: src, Node: node, Online: true}
}

const selfID = "0123456789abcdef0123456789abcdef"

func TestTableLookup(t *testing.T) {
	tb := NewTable("lan")
	if _, ok := tb.Lookup("x"); ok {
		t.Fatal("empty table found a name")
	}
	tb.SetMap(testMap(3, rec("plex", "192.168.1.20", ""), rec("media.plex", "192.168.1.21", ""), rec("test-vm1", "192.168.1.31", "n1")))
	for _, q := range []string{"plex", "plex.lan", "PLEX.Lan.", "plex."} {
		if r, ok := tb.Lookup(q); !ok || r.IP != ip("192.168.1.20") {
			t.Errorf("Lookup(%q) = %+v %v", q, r, ok)
		}
	}
	if r, ok := tb.Lookup("media.plex.lan"); !ok || r.IP != ip("192.168.1.21") {
		t.Errorf("multi-label lookup = %+v %v", r, ok)
	}
	for _, q := range []string{"lan", "nope.lan", "plex.lan.lan", ""} {
		if _, ok := tb.Lookup(q); ok {
			t.Errorf("Lookup(%q) found something", q)
		}
	}
	s := tb.Snapshot()
	if s.Version != 3 || s.Epoch != "e1" || len(s.Records) != 3 || s.Records[0].Name != "media.plex" {
		t.Errorf("snapshot %+v", s)
	}
}

func TestTableSelfRecord(t *testing.T) {
	tb := NewTable("lan")
	// Own record is served without any map (server never reached).
	tb.SetSelf(selfID, "me", ip("192.168.1.5"))
	if r, ok := tb.Lookup("me.lan"); !ok || r.IP != ip("192.168.1.5") || r.Node != selfID {
		t.Fatalf("own record = %+v %v", r, ok)
	}
	// The map's own record is overridden with the local IP.
	tb.SetMap(testMap(1, rec("me", "192.168.1.4", selfID), rec("other", "192.168.1.6", "n2")))
	if r, _ := tb.Lookup("me"); r.IP != ip("192.168.1.5") {
		t.Errorf("own IP = %v, want local 192.168.1.5", r.IP)
	}
	if n := len(tb.Snapshot().Records); n != 2 {
		t.Errorf("%d records, want 2 (no duplicate own record)", n)
	}
	// Renamed: the old name disappears.
	tb.SetSelf(selfID, "me-2", ip("192.168.1.5"))
	if _, ok := tb.Lookup("me"); ok {
		t.Error("old own name still resolves")
	}
	// Another node holds the wanted name in the map → the map wins.
	tb.SetSelf(selfID, "other", ip("192.168.1.5"))
	if r, _ := tb.Lookup("other"); r.IP != ip("192.168.1.6") {
		t.Errorf("other = %v; own record must not shadow another node", r.IP)
	}
}

func TestTableWatch(t *testing.T) {
	tb := NewTable("lan")
	s1, ch := tb.Watch()
	tb.SetMap(testMap(1, rec("a", "192.168.1.1", "")))
	select {
	case <-ch:
	default:
		t.Fatal("no change notification")
	}
	s2, ch2 := tb.Watch()
	if s2 == s1 || s2.Version != 1 {
		t.Fatal("snapshot not replaced")
	}
	// Same content again → no notification.
	tb.SetMap(testMap(1, rec("a", "192.168.1.1", "")))
	tb.SetSelf("", "", netip.Addr{})
	select {
	case <-ch2:
		t.Fatal("notified without a change")
	default:
	}
	// Old snapshots are immutable.
	tb.SetMap(testMap(2, rec("a", "192.168.1.2", "")))
	if r, _ := s2.Lookup("a"); r.IP != ip("192.168.1.1") {
		t.Error("old snapshot changed")
	}
}

func TestSanitizeMap(t *testing.T) {
	m := testMap(1,
		rec("ok", "192.168.1.1", ""),
		api.Record{Name: "Bad_Name", IP: ip("192.168.1.2")},
		api.Record{Name: "v6", IP: ip("fe80::1")},
		api.Record{Name: "zero", IP: ip("0.0.0.0")},
		api.Record{Name: "mapped", IP: ip("::ffff:192.168.1.3")},
		rec("ok", "192.168.1.9", ""), // duplicate
	)
	clean, dropped := sanitizeMap(m)
	if dropped != 4 || len(clean.Records) != 2 || clean.Records[1].IP != ip("192.168.1.3") {
		t.Errorf("clean = %+v dropped %d", clean.Records, dropped)
	}
	if c, _ := sanitizeMap(&api.Map{Suffix: "bad suffix"}); c != nil {
		t.Error("bad suffix accepted")
	}
}

func joinToken() string { return token.New(token.Join, make([]byte, token.FingerprintLen)).String() }

func TestConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.conf")
	os.WriteFile(path, []byte(`
server     = "192.168.1.10"
join_token = "`+joinToken()+`"
name       = "nas-backup"
heartbeat  = "10s"
mode       = "hosts"
state_dir  = "/tmp/x"
ip         = "192.168.1.50"
listen     = "127.0.0.153:5335"
`), 0o644)
	cfg := DefaultConfig()
	if err := LoadConfigFile(path, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "192.168.1.10" || cfg.Name != "nas-backup" || cfg.Heartbeat != 10*time.Second ||
		cfg.Mode != ModeHosts || cfg.StateDir != "/tmp/x" || cfg.IP != "192.168.1.50" || cfg.Suffix != "lan" ||
		cfg.Listen != "127.0.0.153:5335" {
		t.Errorf("cfg = %+v", cfg)
	}
	if withDefaultPort(cfg.Server) != "192.168.1.10:7053" || withDefaultPort("h:1") != "h:1" {
		t.Error("withDefaultPort")
	}

	bad := map[string]func(c *Config){
		"bad token":  func(c *Config) { c.JoinToken = "ldj1-nope" },
		"admin tok":  func(c *Config) { c.JoinToken = token.New(token.Admin, make([]byte, 16)).String() },
		"disc port":  func(c *Config) { c.DiscoveryPort = 70000 },
		"bad name":   func(c *Config) { c.Name = "a.b" },
		"bad mode":   func(c *Config) { c.Mode = "magic" },
		"bad ip":     func(c *Config) { c.IP = "fe80::1" },
		"bad suffix": func(c *Config) { c.Suffix = "" },
		"heartbeat":  func(c *Config) { c.Heartbeat = time.Millisecond },
		"lan listen": func(c *Config) { c.Listen = "192.168.1.50:53" },
		"any listen": func(c *Config) { c.Listen = "0.0.0.0:53" },
		"no port":    func(c *Config) { c.Listen = "127.0.0.1" },
		"hostname":   func(c *Config) { c.Listen = "localhost:53" },
	}
	for name, mut := range bad {
		c := cfg
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := cfg
	c.Server = "" // discovery (M5)
	if err := c.Validate(); err != nil {
		t.Errorf("no server: %v", err)
	}
	c.DiscoveryPort = 0
	if err := c.Validate(); err == nil {
		t.Error("discovery_port 0 accepted")
	}

	for _, ok := range []string{"127.0.0.1:5335", "127.0.0.153:53", "[::1]:53", DefaultListen()} {
		c := cfg
		c.Listen = ok
		if err := c.Validate(); err != nil {
			t.Errorf("listen %s: %v", ok, err)
		}
	}

	os.WriteFile(path, []byte("sever = \"x\"\n"), 0o644)
	if err := LoadConfigFile(path, &cfg); err == nil || !strings.Contains(err.Error(), "sever") {
		t.Errorf("typo key: %v", err)
	}
}

func TestEffectiveHeartbeat(t *testing.T) {
	cases := []struct {
		cfg  time.Duration
		srv  int
		want time.Duration
	}{
		{0, 30, 30 * time.Second},
		{0, 0, 30 * time.Second},
		{10 * time.Second, 30, 10 * time.Second},
		{60 * time.Second, 30, 30 * time.Second}, // capped: would go offline otherwise
	}
	for _, c := range cases {
		if got := effectiveHeartbeat(c.cfg, c.srv); got != c.want {
			t.Errorf("effectiveHeartbeat(%v, %d) = %v, want %v", c.cfg, c.srv, got, c.want)
		}
	}
}

func TestStateFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, StateFile)
	st := persisted{Format: stateFormat, NodeID: newNodeID(), NodeKey: "ldn1-secret", Name: "me"}
	if err := saveState(p, st); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("agent.json mode %v", fi.Mode().Perm())
	}
	os.Chmod(p, 0o644)
	got, err := loadState(p)
	if err != nil || got != st {
		t.Fatalf("loadState = %+v %v", got, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("loose mode not tightened: %v", fi.Mode().Perm())
	}
	os.WriteFile(p, []byte("{"), 0o600)
	if _, err := loadState(p); err == nil {
		t.Error("corrupt agent.json accepted")
	}

	cp := filepath.Join(dir, CacheFile)
	m := testMap(7, rec("a", "192.168.1.1", ""), api.Record{Name: "-bad", IP: ip("192.168.1.2")})
	if err := saveCache(cp, m); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(cp); fi.Mode().Perm() != 0o644 {
		t.Errorf("map.json mode %v", fi.Mode().Perm())
	}
	got2, dropped, err := loadCache(cp)
	if err != nil || got2.Version != 7 || len(got2.Records) != 1 || dropped != 1 {
		t.Errorf("loadCache = %+v %d %v", got2, dropped, err)
	}
	os.WriteFile(cp, []byte("not json"), 0o644)
	if _, _, err := loadCache(cp); err == nil {
		t.Error("corrupt cache accepted")
	}
}

func TestLiveness(t *testing.T) {
	now := time.Now()
	st := Status{Running: true, PID: os.Getpid(), Updated: now, StatusIntervalS: 30}
	if l := st.Liveness(now); l != Alive {
		t.Errorf("fresh = %v", l)
	}
	if l := st.Liveness(now.Add(5 * time.Minute)); l != Stale {
		t.Errorf("old = %v", l)
	}
	st.Running = false
	if l := st.Liveness(now); l != Stopped {
		t.Errorf("stopped = %v", l)
	}
	st.Running, st.PID = true, 0
	if l := st.Liveness(now); l != Dead {
		t.Errorf("no pid = %v", l)
	}
	if _, err := ReadStatus(t.TempDir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadStatus on empty dir: %v", err)
	}
}

func TestBackoff(t *testing.T) {
	b := &backoff{min: time.Second, max: 30 * time.Second}
	var last time.Duration
	for i := 0; i < 10; i++ {
		d := b.next()
		if d < b.cur/2 || d > b.cur || b.cur > 30*time.Second {
			t.Fatalf("step %d: %v (cur %v)", i, d, b.cur)
		}
		last = b.cur
	}
	if last != 30*time.Second {
		t.Errorf("did not reach max: %v", last)
	}
	b.reset()
	if d := b.next(); d > time.Second {
		t.Errorf("after reset: %v", d)
	}
}

// With the main node on this machine (server 127.0.0.1) the UDP trick
// yields a loopback address; DialIPSource falls back to the LAN address.
func TestDialIPSourceLoopbackFallback(t *testing.T) {
	old := lanIP
	t.Cleanup(func() { lanIP = old })
	ctx := context.Background()

	lanIP = func(context.Context) (netip.Addr, error) { return netip.MustParseAddr("192.168.1.220"), nil }
	ip, err := DialIPSource(ctx, "127.0.0.1:7053")
	if err != nil || ip.String() != "192.168.1.220" {
		t.Fatalf("loopback server: got %v, %v; want the LAN address", ip, err)
	}

	lanIP = func(context.Context) (netip.Addr, error) { return netip.Addr{}, errors.New("no LAN") }
	ip, err = DialIPSource(ctx, "127.0.0.1:7053")
	if err != nil || !ip.IsLoopback() {
		t.Fatalf("no LAN address: got %v, %v; want the loopback address (status then warns)", ip, err)
	}
}

// Linux: the agent has its own state dir; an agent installed by an earlier
// version (identity in /var/lib/localdns) keeps its dir; the main node's
// files there do not count.
func TestLinuxStateDir(t *testing.T) {
	root := t.TempDir()
	put := func(dir, file string) {
		p := filepath.Join(root, dir, file)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("{}"), 0o600)
	}
	if got := linuxStateDir(root); got != LinuxStateDir {
		t.Errorf("fresh machine: %s", got)
	}
	put(LegacyLinuxStateDir, "state.json")
	put(LegacyLinuxStateDir, "admin.token")
	if got := linuxStateDir(root); got != LinuxStateDir {
		t.Errorf("main node only: %s", got)
	}
	put(LegacyLinuxStateDir, "install.json")
	if got := linuxStateDir(root); got != LegacyLinuxStateDir {
		t.Errorf("legacy install: %s", got)
	}
	put(LinuxStateDir, StateFile)
	if got := linuxStateDir(root); got != LinuxStateDir {
		t.Errorf("both: the new dir wins: %s", got)
	}

	root = t.TempDir()
	put(LegacyLinuxStateDir, StateFile)
	if got := linuxStateDir(root); got != LegacyLinuxStateDir {
		t.Errorf("legacy identity only: %s", got)
	}
}

// install writes state_dir whenever it is not the preferred default, so a
// legacy agent's dir is pinned in agent.conf.
func TestFormatConfigPinsLegacyStateDir(t *testing.T) {
	t.Setenv("LOCALDNS_STATE_DIR", "")
	c := DefaultConfig()
	c.JoinToken = token.New(token.Join, make([]byte, token.FingerprintLen)).String()
	c.StateDir = preferredStateDir()
	if strings.Contains(FormatConfig(c), "state_dir") {
		t.Errorf("preferred dir written:\n%s", FormatConfig(c))
	}
	c.StateDir = LegacyLinuxStateDir
	if runtime.GOOS == "darwin" {
		c.StateDir = "/some/where"
	}
	out := FormatConfig(c)
	if !strings.Contains(out, `state_dir          = "`+c.StateDir+`"`) {
		t.Errorf("legacy dir not pinned:\n%s", out)
	}
	if installManifest != service.ManifestFile {
		t.Errorf("installManifest %q != service.ManifestFile %q", installManifest, service.ManifestFile)
	}
}
