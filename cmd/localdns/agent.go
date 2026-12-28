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
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/dnsserver"
	"github.com/tiepduong7c9/localdns/internal/service"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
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

func cmdAgent(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	configPath := fs.String("config", agentConfigPath, "config file")
	stateDir := fs.String("state-dir", "", "state dir (default: platform dir, env LOCALDNS_STATE_DIR)")
	srv := fs.String("server", "", "main node host[:port]")
	joinToken := fs.String("join-token", "", "join token (prefer the config file: flags are visible in ps)")
	name := fs.String("name", "", "requested name (default: hostname)")
	ip := fs.String("ip", "", "LAN IPv4 to register (default: auto-detect)")
	listen := fs.String("listen", "", "DNS responder address, loopback IP:port (default: "+agent.DefaultListen()+")")
	mode := fs.String("mode", "", "OS integration: auto | resolver | hosts | off")
	cleanup := fs.Bool("cleanup", false, "undo every system DNS change recorded in applied.json, then exit")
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
		"mode":       func() { cfg.Mode = *mode },
	} {
		if set[flagName] {
			apply()
		}
	}
	if *cleanup {
		return cmdCleanup(cfg, args, stdout)
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	if st, err := os.Stat(*configPath); err == nil && st.Mode().Perm()&0o004 != 0 {
		log.Warn("config file is world-readable but holds the join token; chmod 600 it", "file", *configPath)
	}

	// OS integration needs root. An unprivileged run (development) with
	// mode auto changes nothing system-wide; an explicit mode is an error.
	var osEnv *sysdns.Env
	switch {
	case geteuid() == 0:
		e := sysEnv()
		osEnv = &e
	case cfg.Mode == agent.ModeAuto:
		log.Warn("not running as root: system DNS is left alone (names answer via `localdns resolve` only); install the service or run with sudo")
	case cfg.Mode != agent.ModeOff:
		return fmt.Errorf("mode %s changes system DNS settings and needs root (use mode off or auto for an unprivileged run)", cfg.Mode)
	}

	// Catch SIGTERM before anything starts: a stop during startup still
	// runs Run's cleanup instead of killing the process mid-way.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := agent.New(agent.Options{Config: cfg, Version: version, Log: log, DNS: dnsserver.Factory(log), OS: osEnv})
	if err != nil {
		return err
	}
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
		// A crashed agent leaves its changes; applied.json is the truth.
		if st.Liveness(time.Now()) != agent.Alive {
			if ap, err := sysdns.ReadApplied(*stateDir); err == nil && len(ap.Changes) > 0 {
				fmt.Fprintln(w, "leftover system DNS changes (applied.json):")
				for _, c := range ap.Changes {
					fmt.Fprintf(w, "  - %s\n", c)
				}
				fmt.Fprintln(w, "  they are reconciled when the agent starts again, or undone by `sudo localdns agent --cleanup`")
			}
		}
	} else if !errors.Is(agentErr, os.ErrNotExist) {
		fmt.Fprintf(w, "agent: cannot read status in %s: %v\n", *stateDir, agentErr)
		haveAgent = true
	}

	// Installed, but no status.json yet: just started, or not running.
	var result error
	if !haveAgent {
		if ok, at := installedAgent(*stateDir); ok {
			haveAgent = true
			result = printAgentNoStatus(w, *stateDir, at, time.Now())
		}
	}

	c, err := af.client()
	if err != nil {
		if haveAgent {
			return result // agent machine without admin access: agent section only
		}
		return err
	}
	if haveAgent {
		fmt.Fprintln(w)
	}
	ctx, cancel := withTimeout()
	defer cancel()
	if err := printServerStatus(ctx, w, c); err != nil {
		return err
	}
	return result
}

// agentStartGrace is how long after install an agent without status.json
// counts as "starting" rather than "not running".
var agentStartGrace = time.Minute

var errAgentNotRunning = errors.New("the agent is installed but not running")

// installedAgent reports whether an agent is installed (or has run) on this
// machine, and the newest modification time of its marker files. A bare
// state dir does not count: a legacy Linux agent dir (/var/lib/localdns)
// is also the main node's data dir.
func installedAgent(stateDir string) (bool, time.Time) {
	var newest time.Time
	found := false
	for _, p := range []string{
		agentConfigPath,
		filepath.Join(sysRoot, service.ServiceFile(runtime.GOOS)),
		filepath.Join(stateDir, service.ManifestFile),
		filepath.Join(stateDir, agent.StateFile),
	} {
		if fi, err := os.Stat(p); err == nil {
			found = true
			if fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		}
	}
	return found, newest
}

func printAgentNoStatus(w io.Writer, stateDir string, installed, now time.Time) error {
	if now.Sub(installed) < agentStartGrace {
		fmt.Fprintln(w, "agent:      starting (no status yet) — try again in a few seconds")
		return nil
	}
	fmt.Fprintf(w, "agent:      installed, but not running (no %s in %s)\n", agent.StatusFile, stateDir)
	if runtime.GOOS == "darwin" {
		fmt.Fprintf(w, "  check:  sudo launchctl print system/%s  and  tail %s\n", service.Label, service.LogPath)
	} else {
		fmt.Fprintf(w, "  check:  systemctl status %s  and  journalctl -u %s\n", service.UnitName, service.UnitName)
	}
	return errAgentNotRunning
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
	srv := orDash(st.Server)
	if st.ServerSource != "" && st.Server != "" {
		srv += " (" + st.ServerSource + ")"
	}
	if st.Server == "" && st.Discovery != nil {
		srv, conn = "not found yet", ""
	}
	fmt.Fprintf(tw, "main node:\t%s%s\n", srv, conn)
	if st.Joined == agent.JoinedApproval {
		fmt.Fprintf(tw, "joined:\tby approval (main node certificate pinned in %s)\n", agent.StateFile)
	}
	if d := st.Discovery; d != nil {
		fmt.Fprintf(tw, "discovery:\t%s\n", discoveryLine(d, live, time.Now()))
	}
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
	linked := ""
	if st.MainNode {
		linked = " (the main node's own record: name and IP from server.conf)"
	}
	fmt.Fprintf(tw, "name:\t%s → %s%s\n", name, orDash(st.IP), linked)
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
	if o := st.OS; o != nil {
		state := "not applied"
		switch {
		case live != agent.Alive && len(o.Changes) == 0:
			state = "removed (agent not running)"
		case live != agent.Alive:
			state = "agent not running; changes left in place: " + strings.Join(o.Changes, ", ")
		case o.Applied && o.Healthy:
			state = "applied, healthy"
			if n := warnings(o.Checks); n > 0 {
				state += fmt.Sprintf(" (%d warning%s)", n, map[bool]string{true: "s"}[n > 1])
			}
		case o.Applied:
			state = "applied, NOT healthy (see checks)"
		case o.Error != "":
			state = "FAILED: " + o.Error
		}
		fmt.Fprintf(tw, "os:\t%s (mode %s) — %s\n", o.Backend, o.Mode, state)
		if live == agent.Alive {
			for _, c := range o.Checks {
				mark := "ok  "
				switch {
				case !c.OK:
					mark = "FAIL"
				case c.Warn:
					mark = "warn"
				}
				fmt.Fprintf(tw, "\t  %s %s: %s\n", mark, c.Name, c.Detail)
			}
		}
	} else if live == agent.Alive {
		fmt.Fprintf(tw, "os:\tno system DNS changes (unprivileged run or mode off); use `localdns resolve`\n")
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

// discoveryLine describes the discovery state for `status`.
func discoveryLine(d *agent.DiscoveryStatus, live agent.Liveness, now time.Time) string {
	var s string
	switch d.State {
	case agent.DiscSearching:
		s = "searching by broadcast"
	case agent.DiscRediscovering:
		s = "main node unreachable, searching by broadcast"
	case agent.DiscFailed:
		s = "last search found nothing usable"
	case agent.DiscFound:
		s = "found " + d.Found + " " + ago(d.LastFound)
	case agent.DiscRemembered:
		s = "using the remembered address (no search needed)"
	default:
		s = "idle (main node answering)"
	}
	s += fmt.Sprintf(" — udp %d, %d round", d.Port, d.Rounds)
	if d.Rounds != 1 {
		s += "s"
	}
	s += " this run"
	if !d.NextRound.IsZero() && live == agent.Alive && d.NextRound.After(now) {
		s += ", next in " + d.NextRound.Sub(now).Round(time.Second).String()
	}
	if d.LastError != "" && (d.State == agent.DiscFailed || d.State == agent.DiscRediscovering || d.State == agent.DiscSearching) {
		s += "\n\t  last result: " + d.LastError
	}
	return s
}

func warnings(cs []sysdns.Check) int {
	n := 0
	for _, c := range cs {
		if c.OK && c.Warn {
			n++
		}
	}
	return n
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
