package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/dnsserver"
)

var queryTypes = map[string]dnsmessage.Type{
	"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "SOA": dnsmessage.TypeSOA,
	"NS": dnsmessage.TypeNS, "MX": dnsmessage.TypeMX, "TXT": dnsmessage.TypeTXT, "ANY": dnsmessage.TypeALL,
}

// cmdResolve asks the local agent's DNS responder directly (not the OS
// resolver, so no caches or resolver routing are involved; unlike dig, it
// also finds the responder's port and expands bare names).
func cmdResolve(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	dnsAddr := fs.String("dns", "", "responder address (default: from the agent's status, else its config, else "+agent.DefaultListen()+")")
	qtype := fs.String("type", "A", "query type: A, AAAA, SOA, NS, MX, TXT, ANY")
	tcp := fs.Bool("tcp", false, "query over TCP (default UDP, TCP if truncated)")
	stateDir := fs.String("state-dir", agent.DefaultStateDir(), "agent state dir (to find the responder address)")
	configPath := fs.String("config", agent.DefaultConfigPath, "agent config file (fallback for the address and suffix)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("usage: localdns resolve <name> [--type A] [--tcp] [--dns addr]")
	}
	qt, ok := queryTypes[strings.ToUpper(*qtype)]
	if !ok {
		return usageError(fmt.Sprintf("resolve: unknown type %q", *qtype))
	}
	addr, suffix := resolveTarget(*stateDir, *configPath, flagsSet(fs)["config"])
	if *dnsAddr != "" {
		addr = *dnsAddr
	}
	// Like the OS search domain: "test-vm1" and "media.plex" mean names under
	// the suffix. A trailing dot means the name is complete as given.
	name := pos[0]
	lower := strings.ToLower(name)
	if !strings.HasSuffix(name, ".") && lower != suffix && !strings.HasSuffix(lower, "."+suffix) {
		name += "." + suffix
	}
	name = strings.TrimSuffix(name, ".")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, err := dnsserver.Query(ctx, addr, name, qt, *tcp)
	if err != nil {
		return fmt.Errorf("no answer from the local DNS responder at %s (is the agent running? see `localdns status`): %w", addr, err)
	}
	m := r.Msg
	via := fmt.Sprintf(";; from %s/%s in %s", addr, r.Proto, r.RTT.Round(10*time.Microsecond))
	switch m.RCode {
	case dnsmessage.RCodeSuccess:
		if len(m.Answers) == 0 {
			return fmt.Errorf("%s exists but has no %s record (NODATA from %s)", name, strings.ToUpper(*qtype), addr)
		}
		for _, rr := range m.Answers {
			fmt.Fprintf(w, "%s\t%d\tIN\t%s\t%s\n", rr.Header.Name, rr.Header.TTL, typeName(rr.Header.Type), rdata(rr.Body))
		}
		fmt.Fprintln(w, via)
		return nil
	case dnsmessage.RCodeNameError:
		return fmt.Errorf("%s: no such name (NXDOMAIN from %s)", name, addr)
	case dnsmessage.RCodeRefused:
		return fmt.Errorf("%s is not under .%s: the local responder only answers for .%s names (REFUSED from %s)", name, suffix, suffix, addr)
	}
	return fmt.Errorf("%s: %v from %s", name, m.RCode, addr)
}

// resolveTarget finds the responder address and suffix: the running agent's
// status.json first (it has the address actually bound), then agent.conf,
// then the platform defaults.
func resolveTarget(stateDir, configPath string, explicitConfig bool) (addr, suffix string) {
	addr, suffix = agent.DefaultListen(), "lan"
	if cfg, err := agentConfig(configPath, explicitConfig); err == nil {
		if cfg.Listen != "" {
			addr = cfg.Listen
		}
		if cfg.Suffix != "" {
			suffix = cfg.Suffix
		}
	}
	if st, err := agent.ReadStatus(stateDir); err == nil {
		if st.DNS != nil && st.DNS.Listen != "" {
			addr = st.DNS.Listen
		}
		if st.Suffix != "" {
			suffix = st.Suffix
		}
	}
	return addr, suffix
}

func typeName(t dnsmessage.Type) string {
	for n, v := range queryTypes {
		if v == t && n != "ANY" {
			return n
		}
	}
	return strings.TrimPrefix(t.String(), "Type")
}

func rdata(b dnsmessage.ResourceBody) string {
	switch v := b.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(v.A).String()
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(v.AAAA).String()
	case *dnsmessage.NSResource:
		return v.NS.String()
	case *dnsmessage.SOAResource:
		return fmt.Sprintf("%s %s %d %d %d %d %d", v.NS, v.MBox, v.Serial, v.Refresh, v.Retry, v.Expire, v.MinTTL)
	}
	return fmt.Sprint(b)
}
