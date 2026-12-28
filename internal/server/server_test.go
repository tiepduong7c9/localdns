package server

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/token"
)

type testServer struct {
	*Server
	addr   string
	cancel context.CancelFunc
	errc   chan error
}

// startServer runs a server on 127.0.0.1:0 with a temp (or given) data dir.
func startServer(t *testing.T, dataDir string) *testServer {
	t.Helper()
	if dataDir == "" {
		dataDir = t.TempDir()
	}
	cfg := DefaultConfig()
	cfg.DataDir = dataDir
	cfg.RegisterSelf = false
	return startServerCfg(t, cfg)
}

// startServerCfg runs a server with cfg on 127.0.0.1:0.
func startServerCfg(t *testing.T, cfg Config) *testServer {
	t.Helper()
	s, err := New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ts := &testServer{Server: s, addr: ln.Addr().String(), cancel: cancel, errc: make(chan error, 1)}
	go func() { ts.errc <- s.Serve(ctx, ln) }()
	t.Cleanup(ts.stop)
	return ts
}

func (ts *testServer) stop() {
	if ts.cancel != nil {
		ts.cancel()
		<-ts.errc
		ts.cancel = nil
	}
}

func (ts *testServer) client(tok string) *client.Client {
	return client.New(ts.addr, ts.Fingerprint(), tok)
}

func (ts *testServer) admin() *client.Client { return ts.client(ts.AdminToken()) }

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func apiStatus(err error) int {
	var e *client.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func nodeID(n byte) string { return strings.Repeat("0", 31) + string('0'+n) }

func registerNode(t *testing.T, ts *testServer, n byte, host, addr string) (api.RegisterResponse, *client.Client) {
	t.Helper()
	res, err := ts.client(ts.JoinToken()).Register(ctx(t), api.RegisterRequest{
		NodeID: nodeID(n), Hostname: host, IP: ip(addr), OS: "linux", Version: "test"})
	if err != nil {
		t.Fatalf("register %s: %v", host, err)
	}
	return res, ts.client(res.NodeKey)
}

func TestHealth(t *testing.T) {
	ts := startServer(t, "")
	h, err := ts.client("").Health(ctx(t))
	if err != nil || !h.OK || h.Version != "test" || h.Epoch == "" {
		t.Fatalf("health = %+v, %v", h, err)
	}
}

func TestWrongFingerprintRejected(t *testing.T) {
	ts := startServer(t, "")
	fp := ts.Fingerprint()
	fp[0] ^= 1
	_, err := client.New(ts.addr, fp, "").Health(ctx(t))
	if !errors.Is(err, certs.ErrFingerprint) {
		t.Fatalf("err = %v, want ErrFingerprint", err)
	}
}

func TestTokensInDataDir(t *testing.T) {
	ts := startServer(t, "")
	for _, f := range []string{JoinTokenFile, AdminTokenFile, certs.KeyFile, StateFile} {
		st, err := os.Stat(filepath.Join(ts.cfg.DataDir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", f, st.Mode().Perm())
		}
	}
	j, err := token.Parse(ts.JoinToken(), token.Join)
	if err != nil || !bytes.Equal(j.Fingerprint, ts.Fingerprint()) {
		t.Errorf("join token %v fp mismatch", err)
	}
	a, err := token.Parse(ts.AdminToken(), token.Admin)
	if err != nil || !bytes.Equal(a.Fingerprint, ts.Fingerprint()) {
		t.Errorf("admin token %v fp mismatch", err)
	}
}

func TestRegisterHeartbeatMap(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)

	// Bad join tokens.
	for _, tok := range []string{"", "garbage", ts.AdminToken(), token.New(token.Join, ts.Fingerprint()).String()} {
		_, err := ts.client(tok).Register(c, api.RegisterRequest{NodeID: nodeID(1), Hostname: "a", IP: ip("192.168.1.1")})
		if apiStatus(err) != http.StatusUnauthorized {
			t.Errorf("register with %q: %v, want 401", tok, err)
		}
	}

	reg, node := registerNode(t, ts, 1, "Test-VM1.local", "192.168.1.31")
	if reg.Name != "test-vm1" || reg.FQDN != "test-vm1.lan" || reg.HeartbeatS != 30 || reg.Warning != "" {
		t.Errorf("register response %+v", reg)
	}
	if !strings.HasPrefix(reg.NodeKey, "ldn1-") {
		t.Errorf("node key %q", reg.NodeKey)
	}

	// Duplicate hostname → -2 with a warning.
	reg2, _ := registerNode(t, ts, 2, "test-vm1", "192.168.1.32")
	if reg2.Name != "test-vm1-2" || reg2.Warning == "" {
		t.Errorf("duplicate: %+v", reg2)
	}

	// Invalid request → 400.
	_, err := ts.client(ts.JoinToken()).Register(c, api.RegisterRequest{NodeID: "x", Hostname: "a", IP: ip("192.168.1.1")})
	if apiStatus(err) != http.StatusBadRequest {
		t.Errorf("bad node id: %v", err)
	}
	// Missing IP → source address (127.0.0.1) → rejected as loopback.
	_, err = ts.client(ts.JoinToken()).Register(c, api.RegisterRequest{NodeID: nodeID(3), Hostname: "a"})
	if apiStatus(err) != http.StatusBadRequest {
		t.Errorf("loopback source: %v", err)
	}

	// Map: full map without epoch.
	m, err := node.Map(c, "", 0, 0)
	if err != nil || m == nil || len(m.Records) != 2 || m.Suffix != "lan" {
		t.Fatalf("map = %+v, %v", m, err)
	}
	// Up to date, no wait → nil (304).
	if m2, err := node.Map(c, m.Epoch, m.Version, 0); err != nil || m2 != nil {
		t.Errorf("up-to-date map = %+v, %v", m2, err)
	}
	// Wrong epoch → full map.
	if m2, err := node.Map(c, "other", m.Version, 0); err != nil || m2 == nil {
		t.Errorf("epoch mismatch = %+v, %v", m2, err)
	}

	// Heartbeat with new IP bumps the version.
	hb, err := node.Heartbeat(c, api.HeartbeatRequest{IP: ip("192.168.1.99"), Hostname: "test-vm1"})
	if err != nil || hb.Name != "test-vm1" || hb.MapVersion != m.Version+1 {
		t.Errorf("heartbeat = %+v, %v", hb, err)
	}

	// Map endpoints reject join/admin tokens and bad keys.
	for _, tok := range []string{ts.JoinToken(), ts.AdminToken(), token.New(token.Node, nil).String()} {
		_, err := ts.client(tok).Map(c, "", 0, 0)
		var e *client.Error
		if !errors.As(err, &e) || e.Status != 401 || e.Code != api.CodeUnknownNode {
			t.Errorf("map with %q: %v", tok[:4], err)
		}
	}

	// Deregister → key stops working.
	if err := node.Deregister(c); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Heartbeat(c, api.HeartbeatRequest{IP: ip("192.168.1.99")}); apiStatus(err) != 401 {
		t.Errorf("heartbeat after deregister: %v", err)
	}
}

func TestLongPollWakesOnChange(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	_, node := registerNode(t, ts, 1, "a", "192.168.1.1")
	m, _ := node.Map(c, "", 0, 0)

	type result struct {
		m   *api.Map
		err error
		d   time.Duration
	}
	done := make(chan result, 1)
	go func() {
		start := time.Now()
		m2, err := node.Map(c, m.Epoch, m.Version, 60*time.Second)
		done <- result{m2, err, time.Since(start)}
	}()
	time.Sleep(200 * time.Millisecond) // let the poll start waiting (if not, it gets the new map at once)
	if _, err := ts.admin().PutName(c, "plex", ip("192.168.1.20"), "", false); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.m == nil || r.m.Version != m.Version+1 {
			t.Fatalf("long-poll result %+v %v", r.m, r.err)
		}
		if r.d > 2*time.Second {
			t.Logf("slow: long-poll took %v", r.d) // still well under the 60 s wait
		}
		found := false
		for _, rec := range r.m.Records {
			if rec.Name == "plex" && rec.Source == api.SourceManual && rec.IP == ip("192.168.1.20") {
				found = true
			}
		}
		if !found {
			t.Errorf("plex not in map: %+v", r.m.Records)
		}
	case <-time.After(20 * time.Second): // below the 60 s wait: a missed wake-up fails
		t.Fatal("long-poll did not wake up")
	}
}

// A change made between an agent's map fetch and its next long-poll (the
// agent was busy applying the map, or just started) must not wait for the
// poll to time out: the poll sees the newer version and returns at once.
func TestLongPollChangeBeforePoll(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	_, node := registerNode(t, ts, 1, "a", "192.168.1.1")
	m, err := node.Map(c, "", 0, 0)
	if err != nil || m == nil {
		t.Fatalf("map = %+v, %v", m, err)
	}
	if _, err := ts.admin().PutName(c, "nas", ip("192.168.1.10"), "", false); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	m2, err := node.Map(c, m.Epoch, m.Version, 60*time.Second)
	if err != nil || m2 == nil || m2.Version <= m.Version {
		t.Fatalf("poll after a missed change = %+v, %v; want the newer map", m2, err)
	}
	if d := time.Since(start); d > 10*time.Second { // far below the 60 s wait
		t.Errorf("poll after a missed change took %v", d)
	}
	found := false
	for _, rec := range m2.Records {
		found = found || (rec.Name == "nas" && rec.IP == ip("192.168.1.10"))
	}
	if !found {
		t.Errorf("nas not in map: %+v", m2.Records)
	}
}

func TestLongPollTimeout(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	_, node := registerNode(t, ts, 1, "a", "192.168.1.1")
	m, _ := node.Map(c, "", 0, 0)
	start := time.Now()
	m2, err := node.Map(c, m.Epoch, m.Version, time.Second)
	if err != nil || m2 != nil {
		t.Fatalf("got %+v, %v; want 304", m2, err)
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 3*time.Second {
		t.Errorf("waited %v, want ~1s", d)
	}
}

func TestShutdownEndsLongPoll(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	_, node := registerNode(t, ts, 1, "a", "192.168.1.1")
	m, _ := node.Map(c, "", 0, 0)
	done := make(chan error, 1)
	go func() {
		_, err := node.Map(c, m.Epoch, m.Version, 60*time.Second)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	ts.stop()
	if d := time.Since(start); d > 10*time.Second { // far below the 60 s wait
		t.Errorf("shutdown took %v", d)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second): // below the 60 s wait
		t.Fatal("long-poll still pending after shutdown")
	}
}

func TestAdminNamesAndNodes(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	admin := ts.admin()

	// Admin endpoints need the admin token.
	for _, tok := range []string{"", ts.JoinToken(), token.New(token.Admin, ts.Fingerprint()).String()} {
		if _, err := ts.client(tok).Names(c); apiStatus(err) != 401 {
			t.Errorf("names with bad token: %v", err)
		}
	}
	_, node := registerNode(t, ts, 1, "plex", "192.168.1.5")
	nodeKeyClient := node
	if _, err := nodeKeyClient.Nodes(c); apiStatus(err) != 401 {
		t.Errorf("node key accepted for admin: %v", err)
	}

	// PUT conflict → 409; force renames the node.
	_, err := admin.PutName(c, "plex", ip("192.168.1.20"), "tv", false)
	var e *client.Error
	if !errors.As(err, &e) || e.Status != 409 || e.Code != api.CodeNameConflict {
		t.Fatalf("conflict: %v", err)
	}
	res, err := admin.PutName(c, "plex.lan", ip("192.168.1.20"), "tv", true)
	if err != nil || !res.Created || res.Renamed == nil || res.Renamed.Name != "plex-2" {
		t.Fatalf("force put: %+v %v", res, err)
	}
	// The node learns its new name on the next heartbeat.
	hb, _ := node.Heartbeat(c, api.HeartbeatRequest{IP: ip("192.168.1.5")})
	if hb.Name != "plex-2" || hb.Warning == "" {
		t.Errorf("heartbeat after force: %+v", hb)
	}
	// Invalid name / IP → 400.
	if _, err := admin.PutName(c, "bad_name", ip("192.168.1.1"), "", false); apiStatus(err) != 400 {
		t.Errorf("invalid name: %v", err)
	}
	if _, err := admin.PutName(c, "ok", netip.Addr{}, "", false); apiStatus(err) != 400 {
		t.Errorf("missing IP: %v", err)
	}
	ns, err := admin.Names(c)
	if err != nil || len(ns) != 1 || ns[0].Name != "plex" || ns[0].Comment != "tv" {
		t.Errorf("names = %+v %v", ns, err)
	}

	// Status shows the warning.
	st, err := admin.Status(c)
	if err != nil || st.Nodes != 1 || st.Online != 1 || st.Names != 1 || len(st.Warnings) != 1 {
		t.Errorf("status = %+v %v", st, err)
	}
	if st.Fingerprint != token.FormatFingerprint(ts.Fingerprint()) {
		t.Error("status fingerprint mismatch")
	}

	// Rename node by name, then by ID.
	n, err := admin.RenameNode(c, "plex-2", "mediabox")
	if err != nil || n.Name != "mediabox" || n.Warning != "" {
		t.Errorf("rename: %+v %v", n, err)
	}
	if _, err := admin.RenameNode(c, nodeID(1), "plex"); apiStatus(err) != 409 {
		t.Errorf("rename onto manual name: %v", err)
	}
	if _, err := admin.RenameNode(c, "nope", "x"); apiStatus(err) != 404 {
		t.Errorf("rename missing node: %v", err)
	}

	// Delete name, delete node.
	if err := admin.DeleteName(c, "plex"); err != nil {
		t.Error(err)
	}
	if err := admin.DeleteName(c, "plex"); apiStatus(err) != 404 {
		t.Errorf("second delete: %v", err)
	}
	if err := admin.DeleteNode(c, "mediabox"); err != nil {
		t.Error(err)
	}
	if _, err := node.Heartbeat(c, api.HeartbeatRequest{IP: ip("192.168.1.5")}); apiStatus(err) != 401 {
		t.Errorf("deleted node's key still works: %v", err)
	}
	nodes, _ := admin.Nodes(c)
	if len(nodes) != 0 {
		t.Errorf("nodes left: %+v", nodes)
	}
}

func TestRotateJoinToken(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	old := ts.JoinToken()
	_, node := registerNode(t, ts, 1, "a", "192.168.1.1")

	got, err := ts.admin().JoinToken(c)
	if err != nil || got != old {
		t.Fatalf("get join token: %q %v", got, err)
	}
	newTok, err := ts.admin().RotateJoinToken(c)
	if err != nil || newTok == old {
		t.Fatalf("rotate: %q %v", newTok, err)
	}
	if _, err := ts.client(old).Register(c, api.RegisterRequest{NodeID: nodeID(2), Hostname: "b", IP: ip("192.168.1.2")}); apiStatus(err) != 401 {
		t.Errorf("old join token still works: %v", err)
	}
	if _, err := ts.client(newTok).Register(c, api.RegisterRequest{NodeID: nodeID(2), Hostname: "b", IP: ip("192.168.1.2")}); err != nil {
		t.Errorf("new join token: %v", err)
	}
	// Existing nodes keep working.
	if _, err := node.Heartbeat(c, api.HeartbeatRequest{IP: ip("192.168.1.1")}); err != nil {
		t.Errorf("existing node after rotation: %v", err)
	}
	// The file was updated too.
	f, err := ReadTokenFile(filepath.Join(ts.cfg.DataDir, JoinTokenFile), token.Join)
	if err != nil || f.String() != newTok {
		t.Errorf("join.token file not updated: %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	ts := startServer(t, "")
	c := ctx(t)
	bad := ts.client("lda1-wrong")
	for i := 0; i < 10; i++ {
		if _, err := bad.Names(c); apiStatus(err) != 401 {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := bad.Names(c); apiStatus(err) != http.StatusTooManyRequests {
		t.Errorf("11th attempt: %v, want 429", err)
	}
	// Even a correct token is refused while blocked.
	if _, err := ts.admin().Names(c); apiStatus(err) != http.StatusTooManyRequests {
		t.Errorf("good token while blocked: %v", err)
	}
	// Health stays open.
	if _, err := bad.Health(c); err != nil {
		t.Errorf("health while blocked: %v", err)
	}
}

func TestRestartKeepsStateAndTokens(t *testing.T) {
	dir := t.TempDir()
	ts := startServer(t, dir)
	c := ctx(t)
	reg, _ := registerNode(t, ts, 1, "a", "192.168.1.1")
	ts.admin().PutName(c, "plex", ip("192.168.1.20"), "", false)
	h1, _ := ts.client("").Health(c)
	join, admin, fp := ts.JoinToken(), ts.AdminToken(), ts.Fingerprint()
	ts.stop()

	ts2 := startServer(t, dir)
	if ts2.JoinToken() != join || ts2.AdminToken() != admin || !bytes.Equal(ts2.Fingerprint(), fp) {
		t.Fatal("tokens or certificate changed across restart")
	}
	node := ts2.client(reg.NodeKey)
	m, err := node.Map(c, "", 0, 0)
	if err != nil || m.Epoch != h1.Epoch || len(m.Records) != 2 {
		t.Fatalf("map after restart: %+v %v", m, err)
	}
}

func TestNewDataDirNewEpoch(t *testing.T) {
	a, b := startServer(t, ""), startServer(t, "")
	ha, _ := a.client("").Health(ctx(t))
	hb, _ := b.client("").Health(ctx(t))
	if ha.Epoch == hb.Epoch {
		t.Error("two fresh servers share an epoch")
	}
}

func TestCertChangeUpdatesTokenFingerprint(t *testing.T) {
	dir := t.TempDir()
	ts := startServer(t, dir)
	oldJoin, _ := token.Parse(ts.JoinToken(), token.Join)
	ts.stop()
	os.Remove(filepath.Join(dir, certs.CertFile))
	os.Remove(filepath.Join(dir, certs.KeyFile))

	ts2 := startServer(t, dir)
	newJoin, _ := token.Parse(ts2.JoinToken(), token.Join)
	if bytes.Equal(newJoin.Fingerprint, oldJoin.Fingerprint) {
		t.Error("fingerprint not updated")
	}
	if !bytes.Equal(newJoin.Secret, oldJoin.Secret) {
		t.Error("secret changed")
	}
}

func TestRegisterSelf(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.SelfIP = "192.168.1.10"
	cfg.SelfName = "nas"
	s, err := New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	nodes := s.Registry().Nodes()
	if len(nodes) != 1 || nodes[0].Name != "nas" || !nodes[0].Self || nodes[0].IP != ip("192.168.1.10") {
		t.Fatalf("self node: %+v", nodes)
	}
	s.Close()
	// Turning register_self off removes it on next start.
	cfg.RegisterSelf = false
	s, err = New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := len(s.Registry().Nodes()); n != 0 {
		t.Errorf("%d nodes after register_self=false", n)
	}
}

func TestLoadConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.conf")
	os.WriteFile(path, []byte(`
listen        = ":8053"
suffix        = "home.arpa"
data_dir      = "/data"
register_self = false
node_expiry   = "48h"
`), 0o644)
	cfg := DefaultConfig()
	if err := LoadConfigFile(path, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8053" || cfg.Suffix != "home.arpa" || cfg.DataDir != "/data" || cfg.RegisterSelf || cfg.NodeExpiry != 48*time.Hour {
		t.Errorf("cfg = %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Error(err)
	}
	os.WriteFile(path, []byte("listn = \":1\"\n"), 0o644)
	if err := LoadConfigFile(path, &cfg); err == nil {
		t.Error("typo key accepted")
	}
	cfg.Suffix = "Bad_Suffix"
	if err := cfg.Validate(); err == nil {
		t.Error("bad suffix accepted")
	}
}
