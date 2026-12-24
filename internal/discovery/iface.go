package discovery

import (
	"net"
	"net/netip"
	"strings"
)

// Interface is a network interface as the prober sees it (injectable).
type Interface struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Prefix
}

// SystemInterfaces lists the machine's interfaces.
func SystemInterfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifs))
	for _, ifc := range ifs {
		x := Interface{Name: ifc.Name, Flags: ifc.Flags}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				x.Addrs = append(x.Addrs, p)
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// skipPrefixes are interface names that are VPN tunnels, container or VM
// plumbing, or Apple peer-to-peer links. The main node is on the physical
// LAN, so broadcasting there is pointless (and leaks into VPNs).
var skipPrefixes = []string{
	"utun", "tun", "tap", "tailscale", "wg", "zt", "ppp", "ipsec", "gif", "stf", // VPNs / tunnels
	"docker", "br-", "veth", "virbr", "cni", "flannel", "lxc", "lxd", // containers
	"awdl", "llw", "anpi", "ap1", // Apple wireless direct / internal links
}

// Target is one address a query is sent to.
type Target struct {
	Addr netip.AddrPort
	Via  string // interface name, or "" for the limited broadcast / explicit targets
}

// BroadcastTargets returns the directed broadcast address of every suitable
// IPv4 subnet plus the limited broadcast 255.255.255.255, and the reasons
// interfaces were skipped. Suitable: up, broadcast-capable, not loopback or
// point-to-point, not a VPN/container interface by name, IPv4 prefix /8–/30
// that is not link-local.
func BroadcastTargets(ifs []Interface, port uint16) (targets []Target, skipped []string) {
	seen := map[netip.Addr]bool{}
	for _, ifc := range ifs {
		why := skipReason(ifc)
		if why == "" {
			n := 0
			for _, p := range ifc.Addrs {
				bc, ok := directedBroadcast(p)
				if !ok {
					continue
				}
				n++
				if !seen[bc] {
					seen[bc] = true
					targets = append(targets, Target{Addr: netip.AddrPortFrom(bc, port), Via: ifc.Name})
				}
			}
			if n == 0 {
				why = "no usable IPv4 subnet"
			}
		}
		if why != "" {
			skipped = append(skipped, ifc.Name+" ("+why+")")
		}
	}
	targets = append(targets, Target{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), port)})
	return targets, skipped
}

func skipReason(ifc Interface) string {
	switch {
	case ifc.Flags&net.FlagUp == 0:
		return "down"
	case ifc.Flags&net.FlagLoopback != 0:
		return "loopback"
	case ifc.Flags&net.FlagPointToPoint != 0:
		return "point-to-point"
	case ifc.Flags&net.FlagBroadcast == 0:
		return "no broadcast"
	}
	name := strings.ToLower(ifc.Name)
	for _, p := range skipPrefixes {
		if strings.HasPrefix(name, p) {
			return "VPN/virtual"
		}
	}
	return ""
}

// directedBroadcast returns the subnet broadcast address of an IPv4 prefix
// (192.168.1.31/24 → 192.168.1.255).
func directedBroadcast(p netip.Prefix) (netip.Addr, bool) {
	ip := p.Addr().Unmap()
	bits := p.Bits()
	if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() ||
		bits < 8 || bits > 30 {
		return netip.Addr{}, false
	}
	a := ip.As4()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= ^uint32(0) >> bits
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}
