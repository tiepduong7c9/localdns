package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/dnsserver"
)

// agentConfig builds the agent config: defaults < config file < flags.
// Without -config, the default path is used if it exists.
func agentConfig(configPath string, explicit bool) (agent.Config, error) {
	cfg := agent.DefaultConfig()
	if !explicit && !fileExists(configPath) {
		return cfg, nil
	}
	if err := agent.LoadConfigFile(configPath, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func cmdAgent(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	configPath := fs.String("config", agent.DefaultConfigPath, "config file")
	stateDir := fs.String("state-dir", "", "state dir (default: platform dir, env LOCALDNS_STATE_DIR)")
	srv := fs.String("server", "", "main node host[:port]")
	joinToken := fs.String("join-token", "", "join token (prefer the config file: flags are visible in ps)")
	name := fs.String("name", "", "requested name (default: hostname)")
	ip := fs.String("ip", "", "LAN IPv4 to register (default: auto-detect)")
	listen := fs.String("listen", "", "DNS responder address, loopback IP:port (default: "+agent.DefaultListen()+")")
	verbose := fs.Bool("v", false, "debug logging")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError(fmt.Sprintf("agent: unexpected argument %q", pos[0]))
	}
	set := flagsSet(fs)
	cfg, err := agentConfig(*configPath, set["config"])
	if err != nil {
		return err
	}
	for flagName, apply := range map[string]func(){
		"state-dir":  func() { cfg.StateDir = *stateDir },
		"server":     func() { cfg.Server = *srv },
		"join-token": func() { cfg.JoinToken = *joinToken },
		"name":       func() { cfg.Name = *name },
		"ip":         func() { cfg.IP = *ip },
		"listen":     func() { cfg.Listen = *listen },
	} {
		if set[flagName] {
			apply()
		}
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	if st, err := os.Stat(*configPath); err == nil && st.Mode().Perm()&0o004 != 0 {
		log.Warn("config file is world-readable but holds the join token; chmod 600 it", "file", *configPath)
	}

	a, err := agent.New(agent.Options{Config: cfg, Version: version, Log: log, DNS: dnsserver.Factory(log)})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return a.Run(ctx)
}

// cmdStatus shows the local agent's status (if an agent has run with this
// state dir) and the main node's status (if an admin token is available).
func cmdStatus(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	var af adminFlags
	af.register(fs)
	stateDir := fs.String("state-dir", agent.DefaultStateDir(), "agent state dir")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError("status takes no arguments")
	}

	st, agentErr := agent.ReadStatus(*stateDir)
	haveAgent := agentErr == nil
	if haveAgent {
		printAgentStatus(w, st, time.Now())
	} else if !errors.Is(agentErr, os.ErrNotExist) {
		fmt.Fprintf(w, "agent: cannot read status in %s: %v\n", *stateDir, agentErr)
		haveAgent = true
	}

	c, err := af.client()
	if err != nil {
		if haveAgent {
			return nil // agent machine without admin access: agent section only
		}
		return err
	}
	if haveAgent {
		fmt.Fprintln(w)
	}
	ctx, cancel := withTimeout()
	defer cancel()
	return printServerStatus(ctx, w, c)
}

func printAgentStatus(w io.Writer, st agent.Status, now time.Time) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	live := st.Liveness(now)
	switch live {
	case agent.Alive:
		fmt.Fprintf(tw, "agent:\trunning (pid %d), up %s, localdns %s\n", st.PID, since(now, st.Started), st.Version)
	case agent.Stopped:
		fmt.Fprintf(tw, "agent:\tstopped (last update %s); values below are from its last run\n", ago(st.Updated))
	default:
		fmt.Fprintf(tw, "agent:\t%s (pid %d, last update %s); values below may be outdated\n", live, st.PID, ago(st.Updated))
	}
	conn := " — never contacted"
	switch {
	case live == agent.Stopped:
		conn = ""
	case st.Connected:
		conn = " — connected, last contact " + ago(st.LastContact)
	case !st.UnreachableSince.IsZero():
		conn = fmt.Sprintf(" — unreachable since %s (%s)", st.UnreachableSince.Local().Format(time.DateTime), ago(st.UnreachableSince))
	}
	fmt.Fprintf(tw, "main node:\t%s%s\n", orDash(st.Server), conn)
	if st.LastError != "" {
		fmt.Fprintf(tw, "last error:\t%s\n", st.LastError)
	}
	name := "(not registered yet)"
	if st.FQDN != "" {
		name = st.FQDN
		if !st.Registered {
			name += " (not registered)"
		}
	}
	fmt.Fprintf(tw, "name:\t%s → %s\n", name, orDash(st.IP))
	fmt.Fprintf(tw, "node id:\t%s\n", st.NodeID)
	sync := "never synced"
	if !st.LastSync.IsZero() {
		sync = "last sync " + ago(st.LastSync)
	}
	if st.FromCache {
		sync += ", serving the on-disk cache"
	}
	fmt.Fprintf(tw, "map:\tversion %d, %d records, suffix .%s, %s\n", st.MapVersion, st.Records, st.Suffix, sync)
	if d := st.DNS; d != nil {
		state := "down"
		if d.Up && live == agent.Alive {
			state = "up"
		}
		if d.Error != "" {
			state += " (" + d.Error + ")"
		}
		fmt.Fprintf(tw, "dns:\t%s udp+tcp, %s — %d queries: %d answered, %d not found, %d refused, %d errors, %d dropped\n",
			d.Listen, state, d.Queries, d.Answered, d.NXDomain, d.Refused, d.Errors, d.Dropped)
	}
	fmt.Fprintf(tw, "state dir:\t%s\n", st.StateDir)
	tw.Flush()
	if len(st.Warnings) > 0 {
		fmt.Fprintln(w, "warnings:")
		for _, x := range st.Warnings {
			fmt.Fprintf(w, "  - %s\n", x)
		}
	}
}

func since(now, t time.Time) string {
	d := now.Sub(t).Round(time.Second)
	if d < time.Minute {
		return d.String()
	}
	return d.Round(time.Minute).String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
