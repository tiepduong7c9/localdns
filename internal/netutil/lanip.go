// Package netutil finds this machine's LAN address and decides whether an
// address belongs to this machine. Used by the server (register_self, local
// agents) and by an agent that reaches its main node over loopback.
package netutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// skipPrefixes are interface names that are never the LAN: container
// bridges, VPNs and tunnels.
var skipPrefixes = []string{"docker", "br-", "veth", "virbr", "tun", "tap", "utun", "tailscale", "wg", "lxc", "lxd", "cni", "flannel", "zt", "ppp"}

// Iface is one interface with its addresses (injectable for tests).
type Iface struct {
	Name     string
	Up       bool
	Loopback bool
	Addrs    []netip.Prefix
}

// Interfaces lists the machine's interfaces.
func Interfaces() ([]Iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Iface, 0, len(ifs))
	for _, ifc := range ifs {
		x := Iface{Name: ifc.Name, Up: ifc.Flags&net.FlagUp != 0, Loopback: ifc.Flags&net.FlagLoopback != 0}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				x.Addrs = append(x.Addrs, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
			}
		}
		out = append(out, x)
	}
	return out, nil
}

func skipped(name string) bool {
	for _, p := range skipPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// PickLAN chooses the LAN IPv4 address from ifs: the first private
// (RFC 1918) address on an up, non-loopback interface that is not a
// container bridge or VPN, else the first other usable IPv4 there.
// routeIP (the source address of the default route, if known) wins when it
// is private and on such an interface: on a multi-homed machine it is the
// address facing the rest of the LAN.
func PickLAN(ifs []Iface, routeIP netip.Addr) (netip.Addr, error) {
	var first, fallback netip.Addr
	for _, ifc := range ifs {
		if !ifc.Up || ifc.Loopback || skipped(ifc.Name) {
			continue
		}
		for _, p := range ifc.Addrs {
			ip := p.Addr().Unmap()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			if ip == routeIP && ip.IsPrivate() {
				return ip, nil
			}
			if ip.IsPrivate() && !first.IsValid() {
				first = ip
			}
			if !fallback.IsValid() {
				fallback = ip
			}
		}
	}
	switch {
	case first.IsValid():
		return first, nil
	case fallback.IsValid():
		return fallback, nil
	}
	return netip.Addr{}, errors.New("no LAN IPv4 address found on any interface")
}

// routeProbe is a TEST-NET-1 address (RFC 5737): "connecting" a UDP socket
// to it makes the OS pick the default route's source address. No packet is
// sent.
const routeProbe = "192.0.2.1:9"

// RouteIP returns the source address the OS uses for the default route.
func RouteIP(ctx context.Context) (netip.Addr, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp4", routeProbe)
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("unexpected local address")
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, errors.New("bad local address")
	}
	return ip.Unmap(), nil
}

// LANIP returns this machine's LAN IPv4 address (PickLAN over the real
// interfaces and default route).
func LANIP(ctx context.Context) (netip.Addr, error) {
	ifs, err := Interfaces()
	if err != nil {
		return netip.Addr{}, err
	}
	route, _ := RouteIP(ctx) // no default route (isolated LAN): interfaces only
	return PickLAN(ifs, route)
}

// IsLocal reports whether ip is loopback or one of addrs (this machine's
// addresses). A TCP peer with such a source address runs on this machine:
// the kernel does not accept packets from outside with a local source address.
func IsLocal(ip netip.Addr, ifs []Iface) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, ifc := range ifs {
		for _, p := range ifc.Addrs {
			if p.Addr().Unmap() == ip {
				return true
			}
		}
	}
	return false
}
