package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// addrList is a repeatable ip:port flag.
type addrList []netip.AddrPort

func (l *addrList) String() string { return fmt.Sprint(*l) }
func (l *addrList) Set(s string) error {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		ip, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return fmt.Errorf("%q is not ip or ip:port", s)
		}
		ap = netip.AddrPortFrom(ip, 0) // port filled in from --port
	}
	*l = append(*l, ap)
	return nil
}

// discoverJoinToken finds a join token for `discover`: the flag, the
// environment, or agent.conf (readable by root only, so this may fail).
func discoverJoinToken(flagTok, configPath string) (tok, from string) {
	if flagTok != "" {
		return flagTok, "--join-token"
	}
	if t := os.Getenv("LOCALDNS_JOIN_TOKEN"); t != "" {
		return t, "LOCALDNS_JOIN_TOKEN"
	}
	cfg := agent.DefaultConfig()
	if err := agent.LoadConfigFile(configPath, &cfg); err == nil && cfg.JoinToken != "" {
		return cfg.JoinToken, configPath
	}
	return "", ""
}

// cmdDiscover runs one discovery round and prints every answer, with
// whether its fingerprint matches the join token and whether a pinned TLS
// connection to it works. Troubleshooting aid; changes nothing.
func cmdDiscover(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	joinToken := fs.String("join-token", "", "join token to check fingerprints against (default: env LOCALDNS_JOIN_TOKEN, then agent.conf)")
	configPath := fs.String("config", agentConfigPath, "agent config to read the join token and discovery_port from")
	port := fs.Int("port", 0, "server discovery port (default: discovery_port from agent.conf, else 7054)")
	wait := fs.Duration("wait", 3*time.Second, "how long to listen for answers")
	anyNode := fs.Bool("any", false, "ignore join tokens: list every main node and choose it if exactly one answered (join by approval: the code confirms it)")
	var targets addrList
	fs.Var(&targets, "target", "send to this ip[:port] instead of broadcasting (repeatable)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError("discover takes no arguments")
	}
	cfg := agent.DefaultConfig()
	agent.LoadConfigFile(*configPath, &cfg) // best effort: port only
	p := cfg.DiscoveryPort
	if *port != 0 {
		p = *port
	}
	if p < 1 || p > 65535 {
		return usageError(fmt.Sprintf("--port %d is not a port number", p))
	}
	for i, t := range targets {
		if t.Port() == 0 {
			targets[i] = netip.AddrPortFrom(t.Addr(), uint16(p))
		}
	}
	if *wait < 100*time.Millisecond {
		return usageError("--wait must be at least 100ms")
	}
	// Three tries spread over the first half, then listen: total = wait.
	prober := discovery.Prober{Port: uint16(p), Targets: targets, Tries: 3, Interval: *wait / 4, Wait: *wait / 2}

	tok, from := discoverJoinToken(*joinToken, *configPath)
	if *anyNode {
		tok = ""
	}
	var fp []byte
	if tok != "" {
		jt, err := token.Parse(tok, token.Join)
		if err != nil {
			return fmt.Errorf("join token from %s: %w", from, err)
		}
		fp = jt.Fingerprint
	}

	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()
	var res discovery.Result
	var runErr error
	if fp != nil {
		l := &discovery.Locator{FP: fp, Prober: prober, Linger: *wait + time.Minute}
		res, runErr = l.Run(ctx)
	} else {
		res.Round, runErr = prober.Probe(ctx, nil, 0)
		fps := map[string]bool{}
		for _, a := range res.Round.Answers {
			res.Candidates = append(res.Candidates, discovery.Candidate{Answer: a})
			fps[a.Reply.FP] = true
		}
		if *anyNode && len(fps) == 1 && runErr == nil {
			// One main node (one certificate): the lowest address, like join.Discover.
			chosen := res.Candidates[0].Reply.API
			for _, c := range res.Candidates[1:] {
				x, _ := netip.ParseAddrPort(c.Reply.API)
				if y, _ := netip.ParseAddrPort(chosen); x.Compare(y) < 0 {
					chosen = c.Reply.API
				}
			}
			res.Chosen = chosen
		}
	}
	if runErr != nil && !errors.Is(runErr, discovery.ErrNotFound) {
		return runErr
	}
	if *anyNode {
		from = "--any"
	}
	printRound(w, res, fp, from)
	switch {
	case len(res.Round.Answers) == 0:
		printNoAnswerHint(w, len(targets) > 0)
		return errors.New("no main node answered")
	case fp != nil && res.Chosen == "":
		return errors.New("answers came in, but none matches the join token and passes the TLS check")
	case *anyNode && res.Chosen == "":
		return errors.New("several main nodes answered; choose yours by address (--server)")
	}
	return nil
}

func printRound(w io.Writer, res discovery.Result, fp []byte, tokenFrom string) {
	r := res.Round
	var sent []string
	for _, t := range r.Targets {
		s := t.Addr.String()
		if t.Via != "" {
			s += " (" + t.Via + ")"
		}
		sent = append(sent, s)
	}
	fmt.Fprintf(w, "sent to:   %s\n", strings.Join(sent, ", "))
	if len(r.Skipped) > 0 {
		fmt.Fprintf(w, "skipped:   %s\n", strings.Join(r.Skipped, ", "))
	}
	for _, e := range r.SendErrs {
		fmt.Fprintf(w, "send error: %s\n", e)
	}
	if fp != nil {
		fmt.Fprintf(w, "pinned:    %s (from %s)\n", token.FormatFingerprint(fp), tokenFrom)
	} else if tokenFrom == "--any" {
		fmt.Fprintln(w, "pinned:    - (--any: any main node; join by approval confirms it with a code)")
	} else {
		fmt.Fprintln(w, "pinned:    - (no join token: pass --join-token, set LOCALDNS_JOIN_TOKEN, or run with sudo to read agent.conf)")
	}
	if len(res.Candidates) == 0 {
		fmt.Fprintln(w, "\nno answers")
		return
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "API\tFROM\tHOST\tFINGERPRINT\tMATCH\tTLS\t")
	for _, c := range res.Candidates {
		match, tls := "?", "-"
		if fp != nil {
			match = yesNo(c.FPMatch)
			if c.FPMatch {
				tls = yesNo(c.Verified)
			}
		}
		mark := ""
		if c.Reply.API == res.Chosen && res.Chosen != "" {
			mark = "← chosen"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.Reply.API, c.From, orDash(c.Reply.Host), c.Reply.FP, match, tls, mark)
	}
	tw.Flush()
	for _, c := range res.Candidates {
		if c.Err != "" && c.FPMatch {
			fmt.Fprintf(w, "  %s: %s\n", c.Reply.API, c.Err)
		}
	}
}

// printNoAnswerHint lists the usual reasons nothing answers.
func printNoAnswerHint(w io.Writer, targeted bool) {
	fmt.Fprintln(w, "\nhint: no main node answered. Check that:")
	fmt.Fprintln(w, "  - the main node is running (systemctl status localdns-server, or docker logs localdns)")
	fmt.Fprintln(w, "  - its container uses host networking (network_mode: host); broadcasts never reach a bridge network")
	fmt.Fprintln(w, "  - its firewall allows 7053/tcp and 7054/udp from the LAN")
	fmt.Fprintln(w, "    (DSM: Control Panel → Security → Firewall → Edit Rules)")
	if targeted {
		fmt.Fprintln(w, "  - the --target address is the main node's LAN IP and the port is its discovery port (7054)")
	} else {
		fmt.Fprintln(w, "  - broadcasts reach it: try --target <main-node-IP> to ask it directly (works across routers/VLANs too)")
		// A unicast reply to a broadcast query matches no connection-tracking
		// entry, so stateful host firewalls drop it (--target is unaffected).
		fmt.Fprintln(w, "  - THIS machine's firewall lets the answer in: a reply to a broadcast does not match the")
		fmt.Fprintln(w, "    outgoing query, so stateful firewalls such as firewalld (Fedora, RHEL) drop it. If")
		fmt.Fprintln(w, "    --target <main-node-IP> works, either install with --server <main-node-IP> (no discovery),")
		fmt.Fprintln(w, "    or allow replies from port 7054 (firewalld):")
		fmt.Fprintln(w, `      sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source-port port="7054" protocol="udp" accept'`)
		fmt.Fprintln(w, "      sudo firewall-cmd --reload")
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
