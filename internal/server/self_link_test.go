package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/netutil"
)

// startSelfServer runs a main node with register_self (name hub, self_ip
// 192.168.1.220) on loopback.
func startSelfServer(t *testing.T) *testServer {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.SelfName, cfg.SelfIP = "hub", "192.168.1.220"
	s, err := New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	// This "machine" has 192.168.1.220 on eth0.
	s.localAddrs = func() ([]netutil.Iface, error) {
		return []netutil.Iface{{Name: "eth0", Up: true, Addrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.220/24")}}}, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithCancel(context.Background())
	ts := &testServer{Server: s, addr: ln.Addr().String(), cancel: cancel, errc: make(chan error, 1)}
	go func() { ts.errc <- s.Serve(c, ln) }()
	t.Cleanup(ts.stop)
	return ts
}

// An agent reaching the server over loopback is linked to the self record.
func TestLocalAgentLinkedOverAPI(t *testing.T) {
	ts := startSelfServer(t)
	res, err := ts.client(ts.JoinToken()).Register(ctx(t), api.RegisterRequest{
		NodeID: nodeID(1), Hostname: "localdns", IP: ip("192.168.1.220")})
	if err != nil {
		t.Fatal(err)
	}
	if !res.MainNode || res.Name != "hub" || res.FQDN != "hub.lan" || res.Warning != "" || res.IP != ip("192.168.1.220") {
		t.Fatalf("register response %+v", res)
	}
	node := ts.client(res.NodeKey)
	hb, err := node.Heartbeat(ctx(t), api.HeartbeatRequest{IP: ip("127.0.0.1")})
	if err != nil || !hb.MainNode || hb.Name != "hub" || hb.IP != ip("192.168.1.220") {
		t.Fatalf("heartbeat %+v %v", hb, err)
	}
	st, err := ts.admin().Status(ctx(t))
	if err != nil || st.Nodes != 1 || st.Self == nil || st.Self.Name != "hub" || !st.Self.Agent || len(st.Warnings) != 0 {
		t.Fatalf("status %+v %v", st, err)
	}
	m, err := node.Map(ctx(t), "", 0, 0)
	if err != nil || len(m.Records) != 1 || m.Records[0].Node != nodeID(1) {
		t.Fatalf("map %+v %v", m, err)
	}
	// Uninstall: deregistering keeps the main node's name.
	if err := node.Deregister(ctx(t)); err != nil {
		t.Fatal(err)
	}
	st, err = ts.admin().Status(ctx(t))
	if err != nil || st.Nodes != 1 || st.Self == nil || st.Self.Name != "hub" || st.Self.Agent {
		t.Fatalf("status after deregister %+v %v", st, err)
	}
	if _, err := node.Heartbeat(ctx(t), api.HeartbeatRequest{}); apiStatus(err) != 401 {
		t.Errorf("heartbeat after deregister: %v", err)
	}
}

// Locality is decided by the connection's source address: one of the
// machine's own addresses counts, any other LAN address does not.
func TestRegisterLocality(t *testing.T) {
	ts := startSelfServer(t)
	h := ts.Handler()
	reg := func(remote, id string) api.RegisterResponse {
		t.Helper()
		body := `{"node_id":"` + id + `","hostname":"box","ip":"` + strings.Split(remote, ":")[0] + `"}`
		r := httptest.NewRequest(http.MethodPost, "/v1/register", strings.NewReader(body))
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer "+ts.JoinToken())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("register from %s: %d %s", remote, w.Code, w.Body)
		}
		var res api.RegisterResponse
		json.Unmarshal(w.Body.Bytes(), &res)
		return res
	}
	if res := reg("192.168.1.50:40000", nodeID(2)); res.MainNode || res.Name != "box" {
		t.Errorf("LAN client linked: %+v", res)
	}
	if res := reg("192.168.1.220:40001", nodeID(3)); !res.MainNode || res.Name != "hub" {
		t.Errorf("own LAN address not linked: %+v", res)
	}
	if n := len(ts.Registry().Nodes()); n != 2 {
		t.Errorf("%d nodes, want hub + box", n)
	}
}
