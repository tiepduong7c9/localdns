package netutil

import (
	"context"
	"net/netip"
	"testing"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestPickLAN(t *testing.T) {
	lo := Iface{Name: "lo", Up: true, Loopback: true, Addrs: []netip.Prefix{pfx("127.0.0.1/8")}}
	docker := Iface{Name: "docker0", Up: true, Addrs: []netip.Prefix{pfx("172.17.0.1/16")}}
	ts := Iface{Name: "tailscale0", Up: true, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}}
	eth0 := Iface{Name: "eth0", Up: true, Addrs: []netip.Prefix{pfx("fe80::1/64"), pfx("169.254.3.4/16"), pfx("192.168.1.220/24")}}
	eth1 := Iface{Name: "eth1", Up: true, Addrs: []netip.Prefix{pfx("10.0.0.5/24")}}
	down := Iface{Name: "eth2", Up: false, Addrs: []netip.Prefix{pfx("192.168.9.9/24")}}
	public := Iface{Name: "ens3", Up: true, Addrs: []netip.Prefix{pfx("203.0.113.7/24")}}
	none := netip.Addr{}

	for _, tc := range []struct {
		name  string
		ifs   []Iface
		route netip.Addr
		want  string
	}{
		{"skips loopback, bridges, VPN, link-local", []Iface{lo, docker, ts, down, eth0}, none, "192.168.1.220"},
		{"first private without route", []Iface{lo, eth1, eth0}, none, "10.0.0.5"},
		{"default route source wins", []Iface{lo, eth1, eth0}, netip.MustParseAddr("192.168.1.220"), "192.168.1.220"},
		{"VPN route ignored", []Iface{lo, ts, eth0}, netip.MustParseAddr("100.101.1.2"), "192.168.1.220"},
		{"public fallback", []Iface{lo, public}, none, "203.0.113.7"},
		{"private before public", []Iface{public, eth0}, none, "192.168.1.220"},
	} {
		got, err := PickLAN(tc.ifs, tc.route)
		if err != nil || got.String() != tc.want {
			t.Errorf("%s: got %v, %v; want %s", tc.name, got, err, tc.want)
		}
	}
	if _, err := PickLAN([]Iface{lo, docker, down}, none); err == nil {
		t.Error("only loopback/bridge/down: want an error")
	}
}

func TestIsLocal(t *testing.T) {
	ifs := []Iface{
		{Name: "lo", Up: true, Loopback: true, Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
		{Name: "eth0", Up: true, Addrs: []netip.Prefix{pfx("192.168.1.220/24")}},
	}
	for ip, want := range map[string]bool{
		"127.0.0.1":            true,
		"127.0.0.53":           true, // any 127/8
		"::1":                  true,
		"::ffff:127.0.0.1":     true,
		"192.168.1.220":        true,
		"::ffff:192.168.1.220": true,
		"192.168.1.11":         false,
		"10.0.0.1":             false,
	} {
		if got := IsLocal(netip.MustParseAddr(ip), ifs); got != want {
			t.Errorf("IsLocal(%s) = %v, want %v", ip, got, want)
		}
	}
	if IsLocal(netip.Addr{}, ifs) {
		t.Error("invalid address must not be local")
	}
}

// The real machine: whatever it finds must be a usable IPv4 address.
func TestLANIPRealMachine(t *testing.T) {
	ip, err := LANIP(context.Background())
	if err != nil {
		t.Skipf("no LAN address on this machine: %v", err)
	}
	if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
		t.Errorf("LANIP = %v", ip)
	}
}
