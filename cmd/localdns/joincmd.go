package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/netutil"
	"github.com/tiepduong7c9/localdns/internal/server"
)

// releasesURL is where install.sh and the release tarballs are published.
const releasesURL = "https://github.com/tiepduong7c9/localdns/releases"

// installURL is the project's short install address; it redirects to
// releasesURL + "/latest/download/install.sh".
const installURL = "https://get.tiepduong.dev/localdns"

// lanIP finds this machine's LAN address (a seam for tests).
var lanIP = netutil.LANIP

// releaseTag matches the tags the release workflow publishes.
var releaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// cmdServerJoinCommand is `localdns server join-command`: print the short
// interactive agent install (approve the new machine here, or paste the
// join token), and the full non-interactive command for scripts.
func cmdServerJoinCommand(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server join-command", flag.ContinueOnError)
	configPath := fs.String("config", "", "server config file")
	serverAddr := fs.String("server-addr", "", "address agents use for this main node, host[:port] (default: advertise, self_ip or the LAN IPv4)")
	noServer := fs.Bool("no-server", false, "leave out --server; agents find the main node by UDP broadcast")
	var af adminFlags
	af.register(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError(fmt.Sprintf("server join-command: unexpected argument %q", pos[0]))
	}
	if *noServer && *serverAddr != "" {
		return usageError("server join-command: use either --server-addr or --no-server")
	}
	set := flagsSet(fs)
	cfg, err := serverConfig(*configPath, af.dataDir, set)
	if err != nil {
		return err
	}
	af.dataDir = cfg.DataDir

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	tok, err := currentJoinToken(ctx, cfg, &af)
	if err != nil {
		return err
	}
	addr := ""
	switch {
	case *noServer:
	case *serverAddr != "":
		if addr, err = checkServerAddr(*serverAddr); err != nil {
			return err
		}
	default:
		if addr, err = mainNodeAddr(ctx, cfg); err != nil {
			return fmt.Errorf("%w\npass --server-addr <LAN IP> or --no-server", err)
		}
	}
	printJoinCommand(stdout, version, tok, addr, cfg.ApprovalJoin)
	return nil
}

// printJoinCommand writes the short interactive form first (join by
// approval when it is on, else with the token to paste), then the
// non-interactive one.
func printJoinCommand(w io.Writer, ver, tok, addr string, approval bool) {
	fmt.Fprintf(w, "On the new machine (macOS or Linux), run:\n\n  curl -fsSL %s | sh\n\n", installURL)
	if approval {
		fmt.Fprintf(w, "press Enter at the join token question, and approve it here with:\n\n  localdns pending\n  localdns approve <code>\n\n")
	} else {
		fmt.Fprintf(w, "and paste this join token when asked:\n\n  %s\n\n", tok)
	}
	if addr != "" {
		fmt.Fprintf(w, "Main node address, if it is not found automatically: %s\n\n", addr)
	}
	if approval {
		fmt.Fprintf(w, "Or paste this join token when asked (no approval needed):\n\n  %s\n\n", tok)
	}
	fmt.Fprintf(w, "Non-interactive (scripts):\n\n  %s\n", joinCommand(ver, tok, addr))
}

// joinCommand builds the non-interactive one-liner. A release build pins
// its own version; anything else (dev builds) installs the latest release.
func joinCommand(ver, tok, addr string) string {
	url := installURL
	if releaseTag.MatchString(ver) {
		url = releasesURL + "/download/" + ver + "/install.sh"
	}
	words := []string{"--join-token", tok}
	if addr != "" {
		words = append(words, "--server", addr)
	}
	return "curl -fsSL " + url + " | sh -s -- " + shellJoin(words)
}

// checkServerAddr validates a --server-addr value: host or host:port.
func checkServerAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t/") {
		return "", usageError(fmt.Sprintf("--server-addr: %q is not a host or host:port", s))
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(p); h == "" || err != nil || n < 1 || n > 65535 {
			return "", usageError(fmt.Sprintf("--server-addr: %q is not a host or host:port", s))
		}
	}
	return s, nil
}

// mainNodeAddr is the address agents should use for this main node: the
// advertised address, else self_ip, else the detected LAN IPv4, with the
// API port when it is not the default.
func mainNodeAddr(ctx context.Context, cfg server.Config) (string, error) {
	port := uint16(api.DefaultPort)
	if _, p, err := net.SplitHostPort(cfg.Listen); err == nil {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil && n != 0 {
			port = uint16(n)
		}
	}
	var ap netip.AddrPort
	switch {
	case cfg.Advertise != "":
		if v, err := netip.ParseAddrPort(cfg.Advertise); err == nil {
			ap = v
		} else if ip, err := netip.ParseAddr(cfg.Advertise); err == nil {
			ap = netip.AddrPortFrom(ip, port)
		} else {
			return "", fmt.Errorf("advertise: %q is not an IPv4 address or IPv4:port", cfg.Advertise)
		}
	case cfg.SelfIP != "":
		ip, err := netip.ParseAddr(cfg.SelfIP)
		if err != nil {
			return "", fmt.Errorf("self_ip: %q is not an IP address", cfg.SelfIP)
		}
		ap = netip.AddrPortFrom(ip, port)
	default:
		ip, err := lanIP(ctx)
		if err != nil {
			return "", fmt.Errorf("could not find this machine's LAN address: %v", err)
		}
		ap = netip.AddrPortFrom(ip, port)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if ap.Port() == api.DefaultPort {
		return ap.Addr().String(), nil
	}
	return ap.String(), nil
}
