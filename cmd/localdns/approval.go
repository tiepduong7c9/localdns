package main

// Join by approval (DESIGN.md §18): `localdns pending | approve | deny` on
// the main node, and the agent side of `localdns install` without a join
// token.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/join"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func cmdPending(args []string, w io.Writer) error {
	c, pos, err := adminCommand("pending", args, nil)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError("usage: localdns pending")
	}
	ctx, cancel := withTimeout()
	defer cancel()
	js, err := c.Joins(ctx)
	if err != nil {
		return err
	}
	if len(js) == 0 {
		fmt.Fprintln(w, "No join requests are waiting.")
		if st, err := c.Status(ctx); err == nil && st.Joins != nil && !st.Joins.Enabled {
			fmt.Fprintln(w, "Join by approval is off on this main node (approval_join = false in server.conf).")
		}
		return nil
	}
	now := time.Now()
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CODE\tNAME\tHOSTNAME\tOS\tIP\tFROM\tAGE\tNOTE")
	for _, j := range js {
		note := ""
		if j.Existing != "" {
			note = "re-join of existing node " + j.Existing
		}
		if j.IP != j.Source {
			if note != "" {
				note += "; "
			}
			note += "asks for another IP than it connects from"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", join.FormatCode(j.Code), orDash(j.RequestedName),
			orDash(j.Hostname), orDash(j.OS), j.IP, j.Source, since(now, j.Created), note)
	}
	tw.Flush()
	fmt.Fprintln(w, "\nApprove only the code the new machine shows:  localdns approve <code> [--name n]")
	fmt.Fprintln(w, "Refuse a request:  localdns deny <code>   (requests expire after 10 minutes)")
	return nil
}

func cmdApprove(args []string, w io.Writer) error {
	var name string
	c, pos, err := adminCommand("approve", args, func(fs *flag.FlagSet) {
		fs.StringVar(&name, "name", "", "name for the new node (default: the name it asked for, else its hostname)")
	})
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("usage: localdns approve <code> [--name n]")
	}
	code, ok := join.NormalizeCode(pos[0])
	if !ok {
		return usageError(fmt.Sprintf("approve: %q is not a 6-digit code (e.g. 482913 or 482-913)", pos[0]))
	}
	ctx, cancel := withTimeout()
	defer cancel()
	res, err := c.ApproveJoin(ctx, code, name)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Approved %s: %s → %s. The new machine continues its installation.\n", join.FormatCode(code), res.FQDN, res.Node.IP)
	if res.Warning != "" {
		fmt.Fprintf(w, "warning: %s\n", res.Warning)
	}
	if st, err := c.Status(ctx); err == nil {
		fmt.Fprintf(w, "It pins this main node's certificate %s (it prints the one it pinned).\n", st.Fingerprint)
	}
	return nil
}

func cmdDeny(args []string, w io.Writer) error {
	c, pos, err := adminCommand("deny", args, nil)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError("usage: localdns deny <code>")
	}
	code, ok := join.NormalizeCode(pos[0])
	if !ok {
		return usageError(fmt.Sprintf("deny: %q is not a 6-digit code", pos[0]))
	}
	ctx, cancel := withTimeout()
	defer cancel()
	if err := c.DenyJoin(ctx, code); err != nil {
		return err
	}
	fmt.Fprintf(w, "Denied the join request %s.\n", join.FormatCode(code))
	return nil
}

// cmdJoin is `localdns join`: the approval step of `localdns install`
// without installing anything: the node key and the pinned certificate go
// to the state dir, for `localdns agent -state-dir d` runs (development,
// tests). No root needed if the state dir is writable.
func cmdJoin(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	cfg := agent.DefaultConfig()
	fs.StringVar(&cfg.StateDir, "state-dir", cfg.StateDir, "agent state dir to save the node key in")
	fs.StringVar(&cfg.Server, "server", "", "main node host[:port] (default: find it by UDP broadcast)")
	fs.StringVar(&cfg.Name, "name", "", "requested name (default: hostname)")
	fs.StringVar(&cfg.IP, "ip", "", "LAN IPv4 to register (default: auto-detect)")
	fs.IntVar(&cfg.DiscoveryPort, "discovery-port", cfg.DiscoveryPort, "main node discovery port (UDP)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError("usage: localdns join [--state-dir d] [--server host[:port]] [--name n] [--ip a]")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if _, approved, _ := agent.Identity(cfg.StateDir); approved {
		return fmt.Errorf("%s already holds an approved node key; delete %s to join again", cfg.StateDir, agent.StateFile)
	}
	return approveJoin(w, cfg)
}

// printJoinsStatus prints the approval part of the main node's status.
func printJoinsStatus(w io.Writer, js *api.JoinsStatus) {
	if js == nil {
		return
	}
	if !js.Enabled {
		fmt.Fprintln(w, "join by approval: off (approval_join = false)")
	} else if js.Pending > 0 {
		fmt.Fprintf(w, "join by approval: on, %d waiting (localdns pending)\n", js.Pending)
	} else {
		fmt.Fprintln(w, "join by approval: on, none waiting")
	}
	if len(js.Recent) > 0 {
		fmt.Fprintln(w, "recent joins (last 24 h):")
		for _, ev := range js.Recent {
			who := ev.Hostname
			if ev.Name != "" {
				who = ev.Name + " (hostname " + ev.Hostname + ")"
			}
			fmt.Fprintf(w, "  %s  %-8s  %s  %s from %s\n", ev.Time.Local().Format(time.DateTime), ev.Action,
				join.FormatCode(ev.Code), who, ev.Source)
		}
	}
}

// Seams for tests.
var (
	// stdinIsTerminal decides whether install without a join token may
	// start the approval flow on its own.
	stdinIsTerminal = func() bool {
		fi, err := os.Stdin.Stat()
		return err == nil && fi.Mode()&os.ModeCharDevice != 0
	}
	joinProber = func(port int) discovery.Prober { return discovery.Prober{Port: uint16(port)} }
	osHostname = os.Hostname
	// openConfirm opens the terminal the approval is confirmed on:
	// /dev/tty (stdin may be /dev/null under install.sh), or the file in
	// LOCALDNS_TTY (tests; like install.sh's variable).
	openConfirm = func() (io.ReadCloser, error) {
		if p := os.Getenv("LOCALDNS_TTY"); p != "" {
			return os.Open(p)
		}
		return os.Open("/dev/tty")
	}
)

// errCancelled is returned when the user stops the approval wait.
var errCancelled = errors.New("cancelled: the join request was withdrawn; nothing was installed")

// approveJoin runs the agent side of join by approval for cfg: find the
// main node (cfg.Server, else one discovery round), send the request, show
// the code and wait for the admin; then save the node key and the pinned
// certificate in agent.json. Ctrl-C withdraws the request.
func approveJoin(w io.Writer, cfg agent.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return approveJoinCtx(ctx, w, cfg)
}

func approveJoinCtx(ctx context.Context, w io.Writer, cfg agent.Config) error {
	nodeID, _, err := agent.Identity(cfg.StateDir)
	if err != nil {
		return err
	}
	// The user confirms the approval on this machine's terminal (DESIGN.md
	// §18.3: a fake main node can claim "approved"). No terminal, no join.
	tty, err := openConfirm()
	if err != nil {
		return fmt.Errorf("join by approval needs a terminal on this machine to confirm the approval (%v);\nrun it in a terminal, or use a join token (--join-token)", err)
	}
	defer tty.Close()
	server, hintFP := "", ""
	if cfg.Server != "" {
		server = agent.ServerAddr(cfg.Server)
	} else {
		fmt.Fprintf(w, "Looking for the main node on the LAN (UDP broadcast, port %d)…\n", cfg.DiscoveryPort)
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		a, err := join.Discover(dctx, joinProber(cfg.DiscoveryPort))
		cancel()
		if ctx.Err() != nil {
			return errCancelled
		}
		if err != nil {
			return fmt.Errorf("%w\nIf this machine's firewall drops the answer (firewalld does), give the address: --server <main-node-IP>", err)
		}
		server, hintFP = a.Reply.API, a.Reply.FP
		fmt.Fprintf(w, "Found a main node at %s.\n", server)
	}
	var ip netip.Addr
	if cfg.IP != "" {
		ip, _ = netip.ParseAddr(cfg.IP)
	} else {
		ictx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ip, _ = agent.DialIPSource(ictx, server) // invalid: the server uses the source address
		cancel()
		if ip.IsLoopback() {
			ip = netip.Addr{}
		}
	}
	host, _ := osHostname()
	sess, err := join.Start(ctx, server, join.Request{NodeID: nodeID, Hostname: host, Name: cfg.Name,
		OS: runtime.GOOS, Version: version, IP: ip})
	if ctx.Err() != nil {
		if sess != nil {
			withdraw(sess)
		}
		return errCancelled
	}
	if err != nil {
		return fmt.Errorf("join request to the main node at %s: %w", server, err)
	}
	if hintFP != "" && token.FormatFingerprint(sess.Pin()) != hintFP {
		withdraw(sess)
		return fmt.Errorf("the main node at %s answered discovery with another certificate than its API presents; nothing was trusted", server)
	}
	fmt.Fprintf(w, "\nWaiting for approval on the main node. Code: %s\n\n", join.FormatCode(sess.Code()))
	fmt.Fprintf(w, "  Approve it on the main node with: localdns approve %s — then answer y here.\n", sess.Code())
	fmt.Fprintf(w, "  (localdns pending there lists the request; check that the code matches.)\n")
	fmt.Fprintf(w, "  Ctrl-C cancels. The request expires at %s.\n", sess.Expires().Local().Format("15:04"))
	res, err := sess.Wait(ctx)
	switch {
	case ctx.Err() != nil:
		withdraw(sess)
		fmt.Fprintln(w)
		return errCancelled
	case err != nil:
		return err
	}
	fp := token.FormatFingerprint(sess.Pin())
	fmt.Fprintf(w, "\nApproved by the main node. Did you approve code %s on your main node? [y/N] ", join.FormatCode(sess.Code()))
	if !confirmed(ctx, tty) {
		// Nothing is pinned or saved. The node record the (real) main node
		// created is removed again with the key it sent (best effort).
		discard(sess, res.NodeKey)
		fmt.Fprintf(w, "\nNot confirmed: nothing was pinned, saved or installed.\n")
		fmt.Fprintf(w, "If you did not approve code %s on your main node, this machine may have been talking to a\n", join.FormatCode(sess.Code()))
		fmt.Fprintf(w, "fake main node at %s (certificate fingerprint %s).\n", server, fp)
		fmt.Fprintf(w, "Your main node's fingerprint is in `localdns status` there.\n")
		return errNotConfirmed
	}
	if err := agent.SaveApproval(cfg.StateDir, agent.Approval{NodeID: nodeID, Server: server, Pin: sess.Pin(),
		RequestedName: cfg.Name, Register: res}); err != nil {
		return fmt.Errorf("approved, but saving the node key failed: %w", err)
	}
	fmt.Fprintf(w, "\nApproved as %s. Installing…\n", res.FQDN)
	fmt.Fprintf(w, "  (main node certificate %s is now pinned in %s)\n\n", fp, agent.StateFile)
	return nil
}

// errNotConfirmed is returned when the user does not confirm the approval.
var errNotConfirmed = errors.New("approval not confirmed on this machine; nothing was installed")

// confirmed reads one answer line from tty: only "y" or "yes" (any case)
// is a yes. Ctrl-C or end of input is a no.
func confirmed(ctx context.Context, tty io.Reader) bool {
	ans := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(tty).ReadString('\n')
		ans <- strings.ToLower(strings.TrimSpace(line))
	}()
	select {
	case a := <-ans:
		return a == "y" || a == "yes"
	case <-ctx.Done():
		return false
	}
}

// discard removes the node record of an unconfirmed approval, with its key.
func discard(sess *join.Session, nodeKey string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sess.Discard(ctx, nodeKey)
}

func withdraw(sess *join.Session) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sess.Cancel(ctx)
}
