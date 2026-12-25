package registry

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
)

// clock is a settable time source for tests.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newTestRegistry(t *testing.T, path string) (*Registry, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	r, err := Open(Options{Path: path, Suffix: "lan", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	return r, c
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func id(n int) string { return strings.Repeat("0", 31) + string(rune('0'+n)) }

func key(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func register(t *testing.T, r *Registry, nodeID, hostname, addr string) Node {
	t.Helper()
	n, _, err := r.Register(RegisterParams{NodeID: nodeID, Hostname: hostname, IP: ip(addr), KeyHash: key(nodeID)})
	if err != nil {
		t.Fatalf("Register(%s, %s): %v", nodeID, hostname, err)
	}
	return n
}

func TestRegisterAndNormalise(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	n := register(t, r, id(1), "Tieps-MacBook-Pro.local", "192.168.1.31")
	if n.Name != "tieps-macbook-pro" || n.Preferred != n.Name || Warning(&n) != "" {
		t.Errorf("got name %q preferred %q", n.Name, n.Preferred)
	}
	// Empty normalised hostname → node-<id[:6]>.
	n = register(t, r, "abcdef0123456789abcdef0123456789", "日本語", "192.168.1.32")
	if n.Name != "node-abcdef" {
		t.Errorf("got %q, want node-abcdef", n.Name)
	}
	// Requested name wins over hostname.
	n, _, err := r.Register(RegisterParams{NodeID: id(3), Hostname: "x", RequestedName: "NAS-Backup.lan", IP: ip("192.168.1.33")})
	if err != nil || n.Name != "nas-backup" {
		t.Errorf("requested name: %q, %v", n.Name, err)
	}
}

func TestRegisterValidation(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	bad := []RegisterParams{
		{NodeID: "short", Hostname: "a", IP: ip("192.168.1.2")},
		{NodeID: strings.ToUpper("abcdef0123456789abcdef0123456789"), Hostname: "a", IP: ip("192.168.1.2")},
		{NodeID: id(1), Hostname: "a", IP: ip("127.0.0.1")},
		{NodeID: id(1), Hostname: "a", IP: ip("0.0.0.0")},
		{NodeID: id(1), Hostname: "a", IP: ip("224.0.0.1")},
		{NodeID: id(1), Hostname: "a", IP: ip("fe80::1")},
		{NodeID: id(1), Hostname: "a"},
		{NodeID: id(1), Hostname: "a", RequestedName: "bad_name", IP: ip("192.168.1.2")},
		{NodeID: id(1), Hostname: "a", RequestedName: "two.labels", IP: ip("192.168.1.2")},
	}
	for i, p := range bad {
		if _, _, err := r.Register(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: err = %v, want ErrInvalid", i, err)
		}
	}
	// IPv4-mapped IPv6 is unmapped.
	n, _, err := r.Register(RegisterParams{NodeID: id(1), Hostname: "a", IP: ip("::ffff:192.168.1.2")})
	if err != nil || n.IP != ip("192.168.1.2") {
		t.Errorf("mapped IP: %v %v", n.IP, err)
	}
}

func TestDuplicateHostnameGetsSuffix(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	a := register(t, r, id(1), "test-vm1", "192.168.1.1")
	b := register(t, r, id(2), "test-vm1", "192.168.1.2")
	c := register(t, r, id(3), "TEST-VM1", "192.168.1.3")
	if a.Name != "test-vm1" || b.Name != "test-vm1-2" || c.Name != "test-vm1-3" {
		t.Fatalf("names: %q %q %q", a.Name, b.Name, c.Name)
	}
	if w := Warning(&b); !strings.Contains(w, "test-vm1-2") {
		t.Errorf("warning = %q", w)
	}
	// Rule 1: the same node re-registering keeps its name, even when the
	// original holder is gone and its preferred name is free (rule 5).
	if err := r.DeleteNode(id(1)); err != nil {
		t.Fatal(err)
	}
	b2 := register(t, r, id(2), "test-vm1", "192.168.1.22")
	if b2.Name != "test-vm1-2" {
		t.Errorf("re-register changed name to %q", b2.Name)
	}
	// A new node takes the freed base name.
	d := register(t, r, id(4), "test-vm1", "192.168.1.4")
	if d.Name != "test-vm1" {
		t.Errorf("new node got %q, want test-vm1", d.Name)
	}
}

func TestReRegisterNewKey(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	r.Register(RegisterParams{NodeID: id(1), Hostname: "a", IP: ip("192.168.1.1"), KeyHash: key("old")})
	r.Register(RegisterParams{NodeID: id(1), Hostname: "a", IP: ip("192.168.1.1"), KeyHash: key("new")})
	if _, ok := r.Authenticate(key("old")); ok {
		t.Error("old key still valid")
	}
	if got, ok := r.Authenticate(key("new")); !ok || got != id(1) {
		t.Error("new key not valid")
	}
	// Re-registering with a different requested name renames the node.
	n, _, _ := r.Register(RegisterParams{NodeID: id(1), Hostname: "a", RequestedName: "b", IP: ip("192.168.1.1"), KeyHash: key("new")})
	if n.Name != "b" {
		t.Errorf("name = %q, want b", n.Name)
	}
}

func TestExpiredHolderLosesName(t *testing.T) {
	r, c := newTestRegistry(t, "")
	register(t, r, id(1), "old-pc", "192.168.1.1")
	c.Add(DefaultExpiry + time.Hour)
	n := register(t, r, id(2), "old-pc", "192.168.1.2")
	if n.Name != "old-pc" {
		t.Errorf("name = %q, want old-pc (rule 4)", n.Name)
	}
	if _, err := r.Node(id(1)); !errors.Is(err, ErrNotFound) {
		t.Error("expired node was not deleted")
	}
	if _, ok := r.Authenticate(key(id(1))); ok {
		t.Error("expired node key still valid")
	}
}

func TestOfflineNodeKeepsName(t *testing.T) {
	r, c := newTestRegistry(t, "")
	register(t, r, id(1), "pc", "192.168.1.1")
	c.Add(2 * time.Hour) // offline but not expired
	n := register(t, r, id(2), "pc", "192.168.1.2")
	if n.Name != "pc-2" {
		t.Errorf("name = %q, want pc-2", n.Name)
	}
}

func TestManualNames(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	register(t, r, id(1), "plex", "192.168.1.1")

	// Conflict with a node → 409 without force.
	if _, err := r.PutName("plex", ip("192.168.1.20"), "", false); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want ErrConflict", err)
	}
	// With force the node is renamed (rule 2 + 3).
	res, err := r.PutName("Plex.lan", ip("192.168.1.20"), "media server", true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.Name.Name != "plex" || res.Renamed == nil || res.Renamed.Name != "plex-2" {
		t.Fatalf("res = %+v", res)
	}
	if res.Renamed.Warning == "" {
		t.Error("renamed node has no warning")
	}
	// New nodes cannot take a manual name.
	if n := register(t, r, id(2), "plex", "192.168.1.2"); n.Name != "plex-3" {
		t.Errorf("new node got %q, want plex-3", n.Name)
	}
	// Multi-label names are fine; no conflict with node "plex-2".
	if _, err := r.PutName("media.plex", ip("192.168.1.21"), "", false); err != nil {
		t.Error(err)
	}
	// Update in place: no version bump when unchanged.
	v := r.Map().Version
	res, err = r.PutName("plex", ip("192.168.1.20"), "media server", false)
	if err != nil || res.Created || r.Map().Version != v {
		t.Errorf("idempotent put: created=%v err=%v version %d→%d", res.Created, err, v, r.Map().Version)
	}
	res, _ = r.PutName("plex", ip("192.168.1.25"), "moved", false)
	if res.Created || r.Map().Version != v+1 {
		t.Error("update did not bump version")
	}
	// Validation.
	for _, bad := range []struct{ name, ip string }{{"localhost", "1.2.3.4"}, {"x_y", "1.2.3.4"}, {"ok", "0.0.0.0"}, {"ok", "::1"}} {
		if _, err := r.PutName(bad.name, ip(bad.ip), "", false); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutName(%s, %s) err = %v", bad.name, bad.ip, err)
		}
	}
	if err := r.DeleteName("plex"); err != nil {
		t.Error(err)
	}
	if err := r.DeleteName("plex"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete err = %v", err)
	}
	if got := len(r.Names()); got != 1 {
		t.Errorf("%d names left, want 1", got)
	}
}

func TestPutNameExpiredHolder(t *testing.T) {
	r, c := newTestRegistry(t, "")
	register(t, r, id(1), "nas", "192.168.1.1")
	c.Add(DefaultExpiry + time.Hour)
	res, err := r.PutName("nas", ip("192.168.1.10"), "", false)
	if err != nil || res.Renamed != nil {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(r.Nodes()) != 0 {
		t.Error("expired node not deleted")
	}
}

func TestRenameNode(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	register(t, r, id(1), "a", "192.168.1.1")
	register(t, r, id(2), "b", "192.168.1.2")
	r.PutName("m", ip("192.168.1.9"), "", false)

	if _, err := r.RenameNode("a", "b"); !errors.Is(err, ErrConflict) {
		t.Errorf("rename onto node: %v", err)
	}
	if _, err := r.RenameNode("a", "m"); !errors.Is(err, ErrConflict) {
		t.Errorf("rename onto manual: %v", err)
	}
	if _, err := r.RenameNode("nope", "z"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename missing: %v", err)
	}
	if _, err := r.RenameNode("a", "bad name"); !errors.Is(err, ErrInvalid) {
		t.Errorf("rename invalid: %v", err)
	}
	n, err := r.RenameNode("a.lan", "web")
	if err != nil || n.Name != "web" || n.Preferred != "web" || n.ID != id(1) {
		t.Errorf("rename by name: %+v %v", n, err)
	}
	n, err = r.RenameNode(id(2), "db")
	if err != nil || n.Name != "db" {
		t.Errorf("rename by id: %+v %v", n, err)
	}
}

func TestVersionAndWatch(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	m := r.Map()
	if m.Version != 1 || m.Epoch == "" || m.Suffix != "lan" || m.TTL != TTL {
		t.Fatalf("initial map %+v", m)
	}
	// Up to date → channel.
	got, ch := r.Watch(m.Epoch, m.Version)
	if got != nil || ch == nil {
		t.Fatal("expected wait channel")
	}
	// Different epoch → immediate map.
	if got, _ := r.Watch("other", m.Version); got == nil {
		t.Error("epoch mismatch did not return map")
	}
	register(t, r, id(1), "a", "192.168.1.1")
	select {
	case <-ch:
	default:
		t.Fatal("watch channel not closed after change")
	}
	got, _ = r.Watch(m.Epoch, m.Version)
	if got == nil || got.Version != 2 || len(got.Records) != 1 {
		t.Fatalf("map after register: %+v", got)
	}
	rec := got.Records[0]
	if rec.Name != "a" || rec.IP != ip("192.168.1.1") || rec.Source != api.SourceAuto || !rec.Online || rec.Node != id(1) {
		t.Errorf("record %+v", rec)
	}

	// Heartbeat with same IP: no bump. New IP: bump.
	r.Heartbeat(id(1), ip("192.168.1.1"), "a")
	if v := r.Map().Version; v != 2 {
		t.Errorf("heartbeat without change bumped version to %d", v)
	}
	_, v, err := r.Heartbeat(id(1), ip("192.168.1.50"), "a")
	if err != nil || v != 3 {
		t.Errorf("IP change: v=%d err=%v", v, err)
	}
	if _, _, err := r.Heartbeat(id(9), ip("192.168.1.50"), ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("heartbeat unknown node: %v", err)
	}
}

func TestSweepOfflineAndExpiry(t *testing.T) {
	r, c := newTestRegistry(t, "")
	register(t, r, id(1), "a", "192.168.1.1")
	v := r.Map().Version
	c.Add(DefaultOfflineAfter / 2)
	r.Sweep()
	if r.Map().Version != v {
		t.Error("sweep bumped version while node online")
	}
	c.Add(DefaultOfflineAfter)
	r.Sweep()
	m := r.Map()
	if m.Version != v+1 || m.Records[0].Online {
		t.Errorf("after offline: version %d, online %v", m.Version, m.Records[0].Online)
	}
	// Offline nodes still resolve.
	if len(m.Records) != 1 {
		t.Error("offline node dropped from map")
	}
	// Heartbeat brings it back online with a bump.
	if _, nv, _ := r.Heartbeat(id(1), ip("192.168.1.1"), ""); nv != v+2 {
		t.Errorf("back online: version %d, want %d", nv, v+2)
	}
	c.Add(DefaultExpiry + time.Minute)
	r.Sweep()
	if m := r.Map(); len(m.Records) != 0 {
		t.Errorf("expired node still in map: %+v", m.Records)
	}
}

func TestDeregister(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	register(t, r, id(1), "a", "192.168.1.1")
	if err := r.Deregister(id(1)); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key(id(1))); ok {
		t.Error("key valid after deregister")
	}
	if err := r.Deregister(id(1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("second deregister: %v", err)
	}
}

func TestSelfNode(t *testing.T) {
	r, c := newTestRegistry(t, "")
	n, err := r.EnsureSelf(SelfParams{Hostname: "DS920", IP: ip("192.168.1.10")})
	if err != nil || n.Name != "ds920" || !n.Self || !n.Online {
		t.Fatalf("self %+v %v", n, err)
	}
	v := r.Map().Version
	if _, err := r.EnsureSelf(SelfParams{Hostname: "DS920", IP: ip("192.168.1.10")}); err != nil || r.Map().Version != v {
		t.Error("unchanged EnsureSelf bumped version")
	}
	// Never offline, never expires.
	c.Add(DefaultExpiry * 2)
	r.Sweep()
	m := r.Map()
	if len(m.Records) != 1 || !m.Records[0].Online {
		t.Errorf("self node after long time: %+v", m.Records)
	}
	// Agents cannot take over the self node ID.
	if _, _, err := r.Register(RegisterParams{NodeID: n.ID, Hostname: "x", IP: ip("192.168.1.5")}); !errors.Is(err, ErrConflict) {
		t.Errorf("register with self ID: %v", err)
	}
	if err := r.RemoveSelf(); err != nil || len(r.Nodes()) != 0 {
		t.Errorf("RemoveSelf: %v, %d nodes", err, len(r.Nodes()))
	}
}

func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r, c := newTestRegistry(t, path)
	register(t, r, id(1), "a", "192.168.1.1")
	register(t, r, id(2), "a", "192.168.1.2")
	r.PutName("plex", ip("192.168.1.20"), "tv", false)
	c.Add(time.Minute)
	r.Heartbeat(id(1), ip("192.168.1.1"), "") // lazy: not yet on disk
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}
	before := r.Map()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %v, want 0600", st.Mode().Perm())
	}

	r2, err := Open(Options{Path: path, Suffix: "lan", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	after := r2.Map()
	if after.Epoch != before.Epoch || after.Version != before.Version || len(after.Records) != 3 {
		t.Fatalf("reloaded map differs:\nbefore %+v\nafter  %+v", before, after)
	}
	for i := range before.Records {
		b, a := before.Records[i], after.Records[i]
		if a.Name != b.Name || a.IP != b.IP || a.Source != b.Source || !a.LastSeen.Equal(b.LastSeen) {
			t.Errorf("record %d: %+v vs %+v", i, b, a)
		}
	}
	if got, ok := r2.Authenticate(key(id(2))); !ok || got != id(2) {
		t.Error("node key not valid after reload")
	}
	if n, _ := r2.Node(id(2)); n.Name != "a-2" || n.Preferred != "a" {
		t.Errorf("reloaded node %+v", n)
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("data dir has %d entries, want 1", len(entries))
	}
}

func TestCorruptStateIsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(path, []byte("{not json"), 0o600)
	if _, err := Open(Options{Path: path, Suffix: "lan"}); err == nil {
		t.Error("corrupt state accepted")
	}
	os.WriteFile(path, []byte(`{"format": 99, "epoch": "x"}`), 0o600)
	if _, err := Open(Options{Path: path, Suffix: "lan"}); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestNewEpochForNewState(t *testing.T) {
	dir := t.TempDir()
	r1, _ := newTestRegistry(t, filepath.Join(dir, "a.json"))
	r2, _ := newTestRegistry(t, filepath.Join(dir, "b.json"))
	if r1.Epoch() == r2.Epoch() {
		t.Error("two new states share an epoch")
	}
}

func TestBadSuffix(t *testing.T) {
	if _, err := Open(Options{Suffix: "bad_suffix"}); err == nil {
		t.Error("invalid suffix accepted")
	}
}

// Changing self_name and restarting renames the one self record; the old
// name does not linger and is free for others (e.g. a custom name "nas").
func TestSelfRenameAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r, c := newTestRegistry(t, path)
	old, err := r.EnsureSelf(SelfParams{Hostname: "DS920", RequestedName: "nas", IP: ip("192.168.1.10")})
	if err != nil || old.Name != "nas" {
		t.Fatalf("self %+v %v", old, err)
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}

	r2, err := Open(Options{Path: path, Suffix: "lan", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	n, err := r2.EnsureSelf(SelfParams{Hostname: "lxc", RequestedName: "main-node", IP: ip("192.168.1.220")})
	if err != nil || n.Name != "main-node" || n.ID != old.ID {
		t.Fatalf("renamed self %+v %v (old ID %s)", n, err, old.ID)
	}
	m := r2.Map()
	if len(r2.Nodes()) != 1 || len(m.Records) != 1 || m.Records[0].Name != "main-node" || m.Records[0].IP != ip("192.168.1.220") {
		t.Fatalf("after rename: nodes %+v records %+v", r2.Nodes(), m.Records)
	}
	if _, err := r2.PutName("nas", ip("192.168.1.10"), "the NAS", false); err != nil {
		t.Errorf("old self name not free: %v", err)
	}
}

// An agent on the main node's own machine is linked to the self record:
// one record, the server's name and IP, no duplicate warning.
func TestLocalAgentLinksToSelf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	r, c := newTestRegistry(t, path)
	self, err := r.EnsureSelf(SelfParams{Hostname: "localdns", RequestedName: "hub", IP: ip("192.168.1.220")})
	if err != nil {
		t.Fatal(err)
	}
	agentID := id(7)
	// The agent asks for another name and reports another IP: both ignored.
	n, v, err := r.Register(RegisterParams{NodeID: agentID, Hostname: "localdns", RequestedName: "other",
		IP: ip("10.0.0.5"), KeyHash: key("k1"), Local: true})
	if err != nil {
		t.Fatal(err)
	}
	if !n.Self || n.ID != agentID || n.Name != "hub" || n.IP != ip("192.168.1.220") || Warning(&n) != "" || !Linked(&n) {
		t.Fatalf("linked node %+v (warning %q)", n, Warning(&n))
	}
	m := r.Map()
	if len(m.Records) != 1 || m.Records[0].Node != agentID || m.Records[0].Name != "hub" || m.Version != v {
		t.Fatalf("map after link: %+v", m)
	}
	if got, ok := r.Authenticate(key("k1")); !ok || got != agentID {
		t.Fatalf("agent key: %q %v", got, ok)
	}
	if nodes := r.Nodes(); len(nodes) != 1 || !nodes[0].Agent || !nodes[0].Self {
		t.Fatalf("nodes: %+v", nodes)
	}
	// The original self ID is gone (no ghost record).
	if _, err := r.Node(self.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("old self ID still present: %v", err)
	}

	// Heartbeats keep the server's IP; even a loopback IP is no error.
	v = r.Map().Version
	hb, _, err := r.Heartbeat(agentID, ip("127.0.0.1"), "localdns")
	if err != nil || hb.IP != ip("192.168.1.220") || r.Map().Version != v {
		t.Fatalf("heartbeat: %+v %v (version %d → %d)", hb, err, v, r.Map().Version)
	}

	// Re-registering (lost key) keeps the link and replaces the key.
	if _, _, err := r.Register(RegisterParams{NodeID: agentID, Hostname: "localdns", IP: ip("192.168.1.220"), KeyHash: key("k2"), Local: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key("k1")); ok {
		t.Error("old key still works")
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}

	// Restart with a new self_name: same record, renamed, still linked.
	r2, err := Open(Options{Path: path, Suffix: "lan", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	n2, err := r2.EnsureSelf(SelfParams{Hostname: "localdns", RequestedName: "gateway", IP: ip("192.168.1.220")})
	if err != nil || n2.ID != agentID || n2.Name != "gateway" || !n2.Agent {
		t.Fatalf("self after restart: %+v %v", n2, err)
	}
	if got, ok := r2.Authenticate(key("k2")); !ok || got != agentID {
		t.Fatalf("key after restart: %q %v", got, ok)
	}
	if m := r2.Map(); len(m.Records) != 1 || m.Records[0].Name != "gateway" || m.Records[0].Node != agentID {
		t.Fatalf("map after restart: %+v", m.Records)
	}

	// Uninstall (deregister) unlinks: the name stays, the key stops working.
	v = r2.Map().Version
	if err := r2.Deregister(agentID); err != nil {
		t.Fatal(err)
	}
	if _, ok := r2.Authenticate(key("k2")); ok {
		t.Error("key works after deregister")
	}
	nodes := r2.Nodes()
	if len(nodes) != 1 || !nodes[0].Self || nodes[0].Agent || nodes[0].Name != "gateway" || r2.Map().Version != v {
		t.Fatalf("after deregister: %+v (version %d → %d)", nodes, v, r2.Map().Version)
	}
	// ... and survives a restart unlinked.
	r2.Flush()
	r3, err := Open(Options{Path: path, Suffix: "lan", Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if n3, err := r3.EnsureSelf(SelfParams{Hostname: "localdns", RequestedName: "gateway", IP: ip("192.168.1.220")}); err != nil || n3.Agent {
		t.Fatalf("after restart: %+v %v", n3, err)
	}
	// The same agent installed again links again.
	if n, _, err := r3.Register(RegisterParams{NodeID: agentID, IP: ip("192.168.1.220"), KeyHash: key("k3"), Local: true}); err != nil || !n.Self || n.Name != "gateway" {
		t.Fatalf("relink: %+v %v", n, err)
	}
}

// An agent that registered as a node of its own before (older version:
// "hub-2") is merged into the self record when it registers again locally.
func TestLocalAgentMergesOldRecord(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	if _, err := r.EnsureSelf(SelfParams{Hostname: "localdns", RequestedName: "hub", IP: ip("192.168.1.220")}); err != nil {
		t.Fatal(err)
	}
	agentID := id(5)
	if _, _, err := r.Register(RegisterParams{NodeID: agentID, RequestedName: "hub", IP: ip("192.168.1.220"), KeyHash: key("old")}); err != nil {
		t.Fatal(err)
	}
	if len(r.Nodes()) != 2 || len(r.warnings()) != 1 {
		t.Fatalf("setup: want hub + hub-2 with a warning, got %+v", r.Nodes())
	}
	n, _, err := r.Register(RegisterParams{NodeID: agentID, RequestedName: "hub", IP: ip("192.168.1.220"), KeyHash: key("new"), Local: true})
	if err != nil || n.Name != "hub" || !n.Self {
		t.Fatalf("merge: %+v %v", n, err)
	}
	if nodes := r.Nodes(); len(nodes) != 1 || nodes[0].ID != agentID || len(r.warnings()) != 0 {
		t.Fatalf("after merge: %+v", nodes)
	}
	if _, ok := r.Authenticate(key("old")); ok {
		t.Error("old key of the merged record still works")
	}
}

// A newer local agent (reinstalled with a new identity) takes the link
// over; the old one's key stops working. Agents elsewhere cannot use the
// self record's ID.
func TestLocalAgentTakeoverAndRemote(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	if _, err := r.EnsureSelf(SelfParams{Hostname: "localdns", RequestedName: "hub", IP: ip("192.168.1.220")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Register(RegisterParams{NodeID: id(1), IP: ip("192.168.1.220"), KeyHash: key("a"), Local: true}); err != nil {
		t.Fatal(err)
	}
	n, _, err := r.Register(RegisterParams{NodeID: id(2), IP: ip("192.168.1.220"), KeyHash: key("b"), Local: true})
	if err != nil || n.ID != id(2) || !n.Self {
		t.Fatalf("takeover: %+v %v", n, err)
	}
	if _, ok := r.Authenticate(key("a")); ok {
		t.Error("previous agent's key still works")
	}
	if len(r.Nodes()) != 1 {
		t.Fatalf("nodes: %+v", r.Nodes())
	}
	// Not local: the self record's ID is refused, a new ID is a normal node.
	if _, _, err := r.Register(RegisterParams{NodeID: id(2), Hostname: "x", IP: ip("192.168.1.5"), KeyHash: key("c")}); !errors.Is(err, ErrConflict) {
		t.Errorf("remote register with the self ID: %v", err)
	}
	if n, _, err := r.Register(RegisterParams{NodeID: id(3), Hostname: "laptop", IP: ip("192.168.1.11"), KeyHash: key("d")}); err != nil || n.Self {
		t.Errorf("remote node: %+v %v", n, err)
	}
}

// Without a self record (register_self = false) a local agent is a normal
// node; turning register_self off later drops the link with the record.
func TestLocalAgentWithoutSelf(t *testing.T) {
	r, _ := newTestRegistry(t, "")
	n, _, err := r.Register(RegisterParams{NodeID: id(1), Hostname: "localdns", IP: ip("192.168.1.220"), KeyHash: key("a"), Local: true})
	if err != nil || n.Self || n.Name != "node-000000" {
		t.Fatalf("local without self: %+v %v", n, err)
	}
	// Loopback IPs are still rejected for normal nodes.
	if _, _, err := r.Register(RegisterParams{NodeID: id(2), IP: ip("127.0.0.1"), KeyHash: key("b"), Local: true}); !errors.Is(err, ErrInvalid) {
		t.Errorf("loopback IP without self: %v", err)
	}

	r2, _ := newTestRegistry(t, "")
	r2.EnsureSelf(SelfParams{RequestedName: "hub", IP: ip("192.168.1.220")})
	r2.Register(RegisterParams{NodeID: id(1), IP: ip("192.168.1.220"), KeyHash: key("a"), Local: true})
	if err := r2.RemoveSelf(); err != nil {
		t.Fatal(err)
	}
	if _, ok := r2.Authenticate(key("a")); ok || len(r2.Nodes()) != 0 {
		t.Errorf("after RemoveSelf: key ok=%v nodes %+v", ok, r2.Nodes())
	}
}

func (r *Registry) warnings() []string {
	var w []string
	for _, n := range r.Nodes() {
		if n.Warning != "" {
			w = append(w, n.Warning)
		}
	}
	return w
}
