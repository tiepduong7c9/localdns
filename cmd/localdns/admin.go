package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/server"
	"github.com/tiepduong7c9/localdns/internal/token"
)

const requestTimeout = 15 * time.Second

// adminFlags locate the main node and the admin token.
type adminFlags struct {
	server    string
	tokenFile string
	dataDir   string
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (a *adminFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&a.server, "server", envOr("LOCALDNS_SERVER", "127.0.0.1:7053"), "main node host[:port]")
	fs.StringVar(&a.tokenFile, "admin-token-file", "", "file with the admin token")
	fs.StringVar(&a.dataDir, "data-dir", server.DefaultDataDir(), "server data dir (to find admin.token)")
}

// client returns an API client using the admin token from --admin-token-file,
// LOCALDNS_ADMIN_TOKEN or <data-dir>/admin.token, in that order. The token
// carries the certificate fingerprint, so nothing else is needed to connect.
func (a *adminFlags) client() (*client.Client, error) {
	var raw string
	switch {
	case a.tokenFile != "":
		b, err := os.ReadFile(a.tokenFile)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	case os.Getenv("LOCALDNS_ADMIN_TOKEN") != "":
		raw = os.Getenv("LOCALDNS_ADMIN_TOKEN")
	default:
		p := filepath.Join(a.dataDir, server.AdminTokenFile)
		b, err := os.ReadFile(p)
		if err != nil {
			hint := "run this on the main node (as the user that owns the data dir), or pass --admin-token-file / LOCALDNS_ADMIN_TOKEN"
			return nil, fmt.Errorf("admin token: %w\n%s", err, hint)
		}
		raw = string(b)
	}
	t, err := token.Parse(raw, token.Admin)
	if err != nil {
		return nil, fmt.Errorf("admin token: %w", err)
	}
	return client.New(a.server, t.Fingerprint, t.String()), nil
}

func adminCommand(name string, args []string, extra func(fs *flag.FlagSet)) (*client.Client, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var af adminFlags
	af.register(fs)
	if extra != nil {
		extra(fs)
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return nil, nil, err
	}
	c, err := af.client()
	return c, pos, err
}

func withTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), requestTimeout)
}

// printServerStatus prints the main node's status (admin API).
func printServerStatus(ctx context.Context, w io.Writer, c *client.Client) error {
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "server:\tlocaldns %s, up since %s\n", st.Version, st.Started.Local().Format(time.DateTime))
	fmt.Fprintf(tw, "suffix:\t.%s\n", st.Suffix)
	fmt.Fprintf(tw, "map:\tversion %d, epoch %s\n", st.MapVersion, st.Epoch)
	fmt.Fprintf(tw, "nodes:\t%d (%d online)\n", st.Nodes, st.Online)
	fmt.Fprintf(tw, "custom names:\t%d\n", st.Names)
	fmt.Fprintf(tw, "fingerprint:\t%s\n", st.Fingerprint)
	if self := st.Self; self != nil {
		agent := "no agent on the main node"
		if self.Agent {
			agent = "the agent on the main node is linked to it"
		}
		fmt.Fprintf(tw, "own name:\t%s.%s → %s (%s)\n", self.Name, st.Suffix, self.IP, agent)
	}
	if d := st.Discovery; d != nil {
		fmt.Fprintf(tw, "discovery:\tudp %s — %d queries: %d answered, %d malformed, %d ignored, %d rate-limited\n",
			d.Listen, d.Received, d.Replied, d.Malformed, d.Ignored, d.Limited)
	} else {
		fmt.Fprintf(tw, "discovery:\toff (agents need server = … in agent.conf)\n")
	}
	tw.Flush()
	printJoinsStatus(w, st.Joins)
	if len(st.Warnings) > 0 {
		fmt.Fprintln(w, "warnings:")
		for _, x := range st.Warnings {
			fmt.Fprintf(w, "  - %s\n", x)
		}
	}
	return nil
}

func cmdNames(args []string, w io.Writer) error {
	if len(args) == 0 {
		return usageError("names: expected ls, add or rm")
	}
	sub, args := args[0], args[1:]
	var comment string
	var force bool
	c, pos, err := adminCommand("names "+sub, args, func(fs *flag.FlagSet) {
		if sub == "add" {
			fs.StringVar(&comment, "comment", "", "free-text comment")
			fs.BoolVar(&force, "force", false, "take the name from a node (the node is renamed to name-N)")
		}
	})
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout()
	defer cancel()
	switch sub {
	case "ls", "list":
		if len(pos) != 0 {
			return usageError("usage: names ls")
		}
		return namesLs(ctx, c, w)
	case "add", "set":
		if len(pos) != 2 {
			return usageError("usage: names add <name> <ip> [--comment c] [--force]")
		}
		ip, err := netip.ParseAddr(pos[1])
		if err != nil {
			return usageError(fmt.Sprintf("invalid IP %q", pos[1]))
		}
		res, err := c.PutName(ctx, pos[0], ip, comment, force)
		var ae *client.Error
		if errors.As(err, &ae) && ae.Code == api.CodeNameConflict {
			return fmt.Errorf("%s\nuse --force to give the name to the custom entry", ae.Message)
		}
		if err != nil {
			return err
		}
		verb := "updated"
		if res.Created {
			verb = "added"
		}
		fmt.Fprintf(w, "%s %s → %s\n", verb, res.Name.Name, res.Name.IP)
		if res.Renamed != nil {
			fmt.Fprintf(w, "node %s (%s) renamed to %s\n", res.Renamed.ID[:8], res.Renamed.Hostname, res.Renamed.Name)
		}
		return nil
	case "rm", "remove", "del":
		if len(pos) != 1 {
			return usageError("usage: names rm <name>")
		}
		if err := c.DeleteName(ctx, pos[0]); err != nil {
			return err
		}
		fmt.Fprintf(w, "removed %s\n", pos[0])
		return nil
	default:
		return usageError(fmt.Sprintf("names: unknown subcommand %q", sub))
	}
}

func namesLs(ctx context.Context, c *client.Client, w io.Writer) error {
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return err
	}
	custom, err := c.Names(ctx)
	if err != nil {
		return err
	}
	type row struct{ name, ip, source, status, note string }
	var rows []row
	for _, n := range custom {
		rows = append(rows, row{n.Name, n.IP.String(), "manual", "-", n.Comment})
	}
	for _, n := range nodes {
		note := n.Hostname
		if n.Name != n.Preferred {
			note += fmt.Sprintf(" (wanted %q)", n.Preferred)
		}
		rows = append(rows, row{n.Name, n.IP.String(), "auto", onlineStr(n.Online), note})
	}
	sortRows := func(a, b row) int { return strings.Compare(a.name, b.name) }
	slices.SortFunc(rows, sortRows)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tIP\tSOURCE\tSTATUS\tNOTE")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s.%s\t%s\t%s\t%s\t%s\n", r.name, st.Suffix, r.ip, r.source, r.status, r.note)
	}
	return tw.Flush()
}

func onlineStr(on bool) string {
	if on {
		return "online"
	}
	return "offline"
}

func cmdNodes(args []string, w io.Writer) error {
	if len(args) == 0 {
		return usageError("nodes: expected ls, rename or rm")
	}
	sub, args := args[0], args[1:]
	c, pos, err := adminCommand("nodes "+sub, args, nil)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout()
	defer cancel()
	switch sub {
	case "ls", "list":
		if len(pos) != 0 {
			return usageError("usage: nodes ls")
		}
		nodes, err := c.Nodes(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tIP\tSTATUS\tLAST SEEN\tHOSTNAME\tOS\tID")
		for _, n := range nodes {
			name := n.Name
			switch {
			case n.Self && n.Agent:
				name += " (main, agent)"
			case n.Self:
				name += " (main)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, n.IP, onlineStr(n.Online),
				lastSeen(n), n.Hostname, n.OS, n.ID)
		}
		tw.Flush()
		for _, n := range nodes {
			if n.Warning != "" {
				fmt.Fprintf(w, "warning: %s\n", n.Warning)
			}
		}
		return nil
	case "rename", "mv":
		if len(pos) != 2 {
			return usageError("usage: nodes rename <id|name> <new-name>")
		}
		n, err := c.RenameNode(ctx, pos[0], pos[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "node %s is now %s\n", n.ID[:8], n.Name)
		return nil
	case "rm", "remove", "del":
		if len(pos) != 1 {
			return usageError("usage: nodes rm <id|name>")
		}
		if err := c.DeleteNode(ctx, pos[0]); err != nil {
			return err
		}
		fmt.Fprintf(w, "removed node %s\n", pos[0])
		return nil
	default:
		return usageError(fmt.Sprintf("nodes: unknown subcommand %q", sub))
	}
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func lastSeen(n api.NodeInfo) string {
	if n.Self {
		return "always" // the main node itself
	}
	return ago(n.LastSeen)
}
