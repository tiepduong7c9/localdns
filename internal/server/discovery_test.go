package server

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func TestServeDiscovery(t *testing.T) {
	ts := startServer(t, "")
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	apiPort := netip.MustParseAddrPort(ts.addr).Port()
	dctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ts.ServeDiscovery(dctx, pc, apiPort) }()
	defer func() { cancel(); <-done }()

	jt, _ := token.Parse(ts.JoinToken(), token.Join)
	l := &discovery.Locator{FP: jt.Fingerprint, Prober: discovery.Prober{
		Targets: []netip.AddrPort{pc.LocalAddr().(*net.UDPAddr).AddrPort()},
		Tries:   3, Interval: 100 * time.Millisecond, Wait: 300 * time.Millisecond,
	}}
	res, err := l.Run(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Chosen != ts.addr {
		t.Fatalf("chosen %q, want %q", res.Chosen, ts.addr)
	}
	rep := res.Candidates[0].Reply
	if rep.Suffix != "lan" || rep.Epoch != ts.Registry().Epoch() || rep.FP != token.FormatFingerprint(ts.Fingerprint()) {
		t.Errorf("reply %+v", rep)
	}

	st, err := ts.admin().Status(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if st.Discovery == nil || st.Discovery.Replied == 0 || st.Discovery.Listen != pc.LocalAddr().String() {
		t.Errorf("status discovery %+v", st.Discovery)
	}
}

func TestDiscoveryConfig(t *testing.T) {
	base := DefaultConfig()
	base.DataDir = t.TempDir()
	for _, bad := range []func(*Config){
		func(c *Config) { c.Discovery = "7054" },
		func(c *Config) { c.Advertise = "nas.lan" },
		func(c *Config) { c.Advertise = "0.0.0.0:7053" },
		func(c *Config) { c.Advertise = "127.0.0.1" },
		func(c *Config) { c.Advertise = "[fe80::1]:7053" },
		func(c *Config) { c.Advertise = "192.168.1.10:0" },
	} {
		c := base
		bad(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("accepted discovery=%q advertise=%q", c.Discovery, c.Advertise)
		}
	}
	for adv, want := range map[string]string{"192.168.1.10": "192.168.1.10:7053", "192.168.1.10:8443": "192.168.1.10:8443", "": "invalid AddrPort"} {
		c := base
		c.Advertise = adv
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", adv, err)
		}
		ap, _ := c.advertise(7053)
		if ap.String() != want {
			t.Errorf("%q → %s", adv, ap)
		}
	}
	c := base
	c.Discovery = ""
	if err := c.Validate(); err != nil {
		t.Errorf("disabled discovery rejected: %v", err)
	}
}

// ListenAndServe binds discovery on the wildcard address so broadcasts arrive.
func TestListenAndServeDiscovery(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RegisterSelf = false
	cfg.Listen = "127.0.0.1:0"
	cfg.Discovery = "127.0.0.1:0"
	s, err := New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(c) }()
	deadline := time.Now().Add(20 * time.Second) // generous for loaded CI runners
	for s.discoveryStatus() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	d := s.discoveryStatus()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d == nil || !strings.HasPrefix(d.Listen, "127.0.0.1:") {
		t.Fatalf("discovery not started: %+v", d)
	}

	// A port conflict is a clear startup error.
	busy, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer busy.Close()
	cfg.DataDir = t.TempDir()
	cfg.Discovery = busy.LocalAddr().String()
	s2, err := New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = s2.ListenAndServe(context.Background())
	if err == nil || !strings.Contains(err.Error(), "discovery") {
		t.Fatalf("err %v", err)
	}
}
