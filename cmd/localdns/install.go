package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/service"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// Seams for tests: the system root, command runner, effective uid and the
// binary path. Production uses the real system.
var (
	sysRoot    = ""               // "" = "/"
	sysRunner  sysdns.Runner      // nil = real commands
	geteuid    = os.Geteuid       //
	executable = os.Executable    //
	stopWait   = 20 * time.Second // uninstall: wait for the agent to exit
	sleep      = time.Sleep       //
	// agentConfigPath is the default agent config (tests point it elsewhere).
	agentConfigPath = agent.DefaultConfigPath
)

func sysEnv() sysdns.Env { return sysdns.Env{Root: sysRoot, Run: sysRunner} }

func svcEnv(out io.Writer) service.Env {
	return service.Env{Root: sysRoot, Run: sysRunner, Out: out}
}

// errNeedRoot is returned after printing the sudo command to re-run.
var errNeedRoot = errors.New("this command changes system files and needs root; nothing was changed")

// needRoot prints what the command would do and the exact sudo command.
func needRoot(w io.Writer, cmd string, args []string, plan []string) error {
	if len(plan) > 0 {
		fmt.Fprintf(w, "localdns %s needs root. It will:\n", cmd)
		for _, p := range plan {
			fmt.Fprintf(w, "  - %s\n", p)
		}
		fmt.Fprintln(w)
	} else {
		fmt.Fprintf(w, "localdns %s needs root.\n", cmd)
	}
	exe, err := executable()
	if err != nil {
		exe = "localdns"
	}
	fmt.Fprintf(w, "Re-run it with sudo:\n\n  sudo %s\n\n", shellJoin(append([]string{exe, cmd}, args...)))
	return errNeedRoot
}

// shellJoin quotes words for a POSIX shell.
func shellJoin(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = shellQuote(w)
	}
	return strings.Join(out, " ")
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-./:=@%+,", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func cmdInstall(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	configPath := fs.String("config", agentConfigPath, "agent config file to write")
	srv := fs.String("server", "", "main node host[:port] (default: find it by UDP broadcast)")
	joinToken := fs.String("join-token", "", "join token (from `localdns server token` on the main node); without it, install asks the main node for approval")
	approve := fs.Bool("approve", false, "join by approval even when stdin is not a terminal (install.sh); the code is still confirmed on this machine's terminal (/dev/tty)")
	name := fs.String("name", "", "requested name (default: hostname)")
	ip := fs.String("ip", "", "LAN IPv4 to register (default: auto-detect)")
	mode := fs.String("mode", "", "OS integration: auto | resolver | hosts | off (default auto)")
	listen := fs.String("listen", "", "DNS responder address (default "+agent.DefaultListen()+")")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0 || (len(pos) == 1 && pos[0] == "agent"):
	case len(pos) == 1 && pos[0] == "server":
		return usageError("install server: the main node runs in Docker (see README) or as `localdns server`; only the agent installs as a service in this version")
	default:
		return usageError("usage: localdns install [agent] [--join-token ldj1-…] [--server host[:port]] [--name n]")
	}
	set := flagsSet(fs)
	if *approve && set["join-token"] {
		return usageError("install: use either --join-token or --approve")
	}

	// Build and validate the config before asking for root, so a typo is
	// reported at once. An existing config is the base (re-install/upgrade).
	cfg := agent.DefaultConfig()
	loaded := false
	if err := agent.LoadConfigFile(*configPath, &cfg); err == nil {
		loaded = true
	} else if !errors.Is(err, os.ErrNotExist) && !(errors.Is(err, os.ErrPermission) && geteuid() != 0) {
		return err
	}
	for flagName, apply := range map[string]func(){
		"server": func() { cfg.Server = *srv }, "join-token": func() { cfg.JoinToken = *joinToken },
		"name": func() { cfg.Name = *name }, "ip": func() { cfg.IP = *ip },
		"mode": func() { cfg.Mode = *mode }, "listen": func() { cfg.Listen = *listen },
	} {
		if set[flagName] {
			apply()
		}
	}
	unreadable := !loaded && fileExists(*configPath)
	if !unreadable {
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	if *approve {
		cfg.JoinToken = "" // a token from an existing agent.conf is replaced by the approval
	}
	// Without a join token the node joins by approval (DESIGN.md §18),
	// unless it already did (re-install, upgrade).
	needApproval := false
	if cfg.JoinToken == "" && !unreadable {
		_, approved, _ := agent.Identity(cfg.StateDir) // unreadable as non-root: decided again as root
		switch {
		case *approve || (!approved && stdinIsTerminal()):
			needApproval = true
		case !approved && geteuid() == 0:
			return errors.New("no join token, and no terminal to show an approval code on.\n" +
				"Run it in a terminal (it shows a code to approve on the main node and asks you to confirm it here),\n" +
				"or pass --join-token (on the main node: localdns server join-command)")
		}
	}
	if cfg.Server == "" && !unreadable {
		if cfg.JoinToken == "" {
			fmt.Fprintf(stdout, "note: no --server given: the main node is found by UDP broadcast (port %d); you confirm it\n  with the code shown below, and the agent remembers its address and certificate.\n\n", cfg.DiscoveryPort)
		} else {
			fmt.Fprintf(stdout, "note: no --server given: the agent will find the main node by UDP broadcast (port %d),\n  accept it only if its certificate matches the join token, and remember the address.\n\n", cfg.DiscoveryPort)
		}
	}
	env := svcEnv(stdout)
	in := service.Install{ConfigPath: *configPath, Config: []byte(agent.FormatConfig(cfg)), StateDir: cfg.StateDir}
	if err := env.Check(); err != nil {
		return err
	}
	if geteuid() != 0 {
		return needRoot(stdout, "install", args, env.Plan(in))
	}
	if in.Executable, err = executable(); err != nil {
		return err
	}
	if in.Executable, err = filepath.EvalSymlinks(in.Executable); err != nil {
		return err
	}

	if needApproval {
		// Before anything is installed: Ctrl-C or a denial leaves no trace.
		if err := approveJoin(stdout, cfg); err != nil {
			return err
		}
	} else if jt, err := token.Parse(cfg.JoinToken, token.Join); err == nil {
		// Reachability check: a warning only (the agent retries forever).
		checkMainNode(stdout, cfg, jt.Fingerprint)
	}
	fmt.Fprintln(stdout, "Installing the localdns agent:")
	started := time.Now()
	if err := env.Install(context.Background(), in); err != nil {
		return err
	}
	waitAgentStarted(stdout, cfg.StateDir, started)
	fmt.Fprintf(stdout, "\nDone. Check it with:  localdns status\nRemove everything with:  sudo localdns uninstall\n")
	return nil
}

// startWait is how long install waits for the new agent's first status.
var startWait = 5 * time.Second

// waitAgentStarted waits until an agent started after `since` reports its
// status, so `localdns status` right after install has something to show.
func waitAgentStarted(w io.Writer, stateDir string, since time.Time) {
	const step = 200 * time.Millisecond
	for waited := time.Duration(0); ; waited += step {
		st, err := agent.ReadStatus(stateDir)
		// Started is compared with second slack: an old status.json from a
		// previous run (re-install) must not count.
		if err == nil && st.Liveness(time.Now()) == agent.Alive && !st.Started.Before(since.Add(-time.Second)) {
			fmt.Fprintf(w, "  - agent running (pid %d)\n", st.PID)
			return
		}
		if waited >= startWait {
			fmt.Fprintf(w, "  - the agent has not reported its status after %v; it may still be starting\n", startWait)
			return
		}
		sleep(step)
	}
}

// checkMainNode tells the user whether the main node can be reached now:
// a health check for a configured server, else one discovery round.
var checkMainNode = func(w io.Writer, cfg agent.Config, fp []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if cfg.Server != "" {
		c := client.New(agent.ServerAddr(cfg.Server), fp, "")
		err := retryReach(ctx, func(ctx context.Context) error {
			_, err := c.Health(ctx)
			return err
		})
		if err != nil {
			fmt.Fprintf(w, "warning: main node %s is not reachable now (%v); the agent will keep trying\n", cfg.Server, err)
		}
		return
	}
	l := &discovery.Locator{FP: fp, Prober: discovery.Prober{Port: uint16(cfg.DiscoveryPort)}}
	addr, err := l.Locate(ctx)
	if err != nil {
		fmt.Fprintf(w, "warning: discovery found no main node now (%v)\n  the agent will keep searching; `localdns discover` shows what answers\n", err)
		return
	}
	fmt.Fprintf(w, "Found the main node at %s (certificate verified).\n", addr)
}

// reachWait is how long install keeps retrying the main node's health
// check before it warns. A server started a moment earlier (`systemctl
// start localdns-server` right before `localdns install`) needs a second or
// two before it accepts connections.
var reachWait = 5 * time.Second

// retryReach calls check until it succeeds or about reachWait has passed,
// with a short growing pause between attempts, and returns the last error.
func retryReach(ctx context.Context, check func(context.Context) error) error {
	pause := 100 * time.Millisecond
	start := time.Now()
	var waited time.Duration
	for {
		actx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := check(actx)
		cancel()
		if err == nil || ctx.Err() != nil {
			return err
		}
		// waited counts the pauses (tests replace sleep); the clock covers
		// slow attempts.
		if waited+pause > reachWait || time.Since(start)+pause > reachWait {
			return err
		}
		sleep(pause)
		waited += pause
		pause = min(pause*2, time.Second)
	}
}

func cmdUninstall(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	configPath := fs.String("config", agentConfigPath, "agent config file")
	purge := fs.Bool("purge", false, "also delete the config and the agent state (node identity)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || (len(pos) == 1 && pos[0] != "agent") {
		return usageError("usage: localdns uninstall [--purge]")
	}
	if geteuid() != 0 {
		plan := []string{"stop and remove the localdns agent service", "undo every DNS change in applied.json", "deregister this node from the main node (best effort)", "remove " + service.BinaryPath + " if install put it there"}
		if *purge {
			plan = append(plan, "delete "+*configPath+" and the agent state dir")
		}
		return needRoot(stdout, "uninstall", args, plan)
	}
	cfg := agent.DefaultConfig()
	cfgErr := agent.LoadConfigFile(*configPath, &cfg)
	if cfgErr != nil && !errors.Is(cfgErr, os.ErrNotExist) {
		fmt.Fprintf(stdout, "warning: %v (using the default state dir %s)\n", cfgErr, cfg.StateDir)
	}
	fmt.Fprintln(stdout, "Removing the localdns agent:")
	err = svcEnv(stdout).Uninstall(context.Background(), service.Uninstall{
		ConfigPath: *configPath,
		StateDir:   cfg.StateDir,
		Purge:      *purge,
		WaitStopped: func(ctx context.Context) error {
			return waitAgentStopped(cfg.StateDir, stopWait)
		},
		Cleanup: func(ctx context.Context) ([]string, error) {
			return sysdns.Cleanup(ctx, sysEnv(), cfg.StateDir)
		},
		Deregister: func(ctx context.Context) error {
			if cfgErr != nil {
				return nil
			}
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			reg, err := agent.Deregister(ctx, cfg)
			if reg && err == nil {
				fmt.Fprintln(stdout, "  - deregistered from the main node")
			}
			return err
		},
	})
	if err != nil {
		return fmt.Errorf("uninstall finished with errors; see docs/TESTING-M4.md for manual cleanup: %w", err)
	}
	fmt.Fprintln(stdout, "\nDone.")
	return nil
}

// waitAgentStopped waits until the agent's status says it is no longer
// running (it removes its DNS changes on the way out).
func waitAgentStopped(stateDir string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		st, err := agent.ReadStatus(stateDir)
		if err != nil || st.Liveness(time.Now()) != agent.Alive {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("agent (pid %d) still running after %v", st.PID, limit)
		}
		sleep(200 * time.Millisecond)
	}
}

// cmdCleanup is `localdns agent --cleanup`: undo every recorded change.
func cmdCleanup(cfg agent.Config, args []string, stdout io.Writer) error {
	if geteuid() != 0 {
		return needRoot(stdout, "agent", args, []string{"undo every DNS change recorded in " + filepath.Join(cfg.StateDir, sysdns.AppliedFile)})
	}
	if st, err := agent.ReadStatus(cfg.StateDir); err == nil && st.Liveness(time.Now()) == agent.Alive {
		fmt.Fprintf(stdout, "warning: the agent is running (pid %d) and will apply its changes again; stop the service first\n", st.PID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, err := sysdns.Cleanup(ctx, sysEnv(), cfg.StateDir)
	for _, d := range done {
		fmt.Fprintf(stdout, "removed %s\n", d)
	}
	if err != nil {
		return err
	}
	if len(done) == 0 {
		fmt.Fprintln(stdout, "nothing to clean up")
	}
	return nil
}
