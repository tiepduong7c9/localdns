// Command localdns: stable LAN names without a cloud.
//
// M1 implements the main node (`localdns server`) and the admin CLI; M2 the
// agent (`localdns agent`: register, heartbeat, map sync + cache) and its
// status; M3 the agent's loopback DNS responder and `localdns resolve`; M4
// the OS integration and `install` / `uninstall`; M5 main-node discovery
// by UDP broadcast (`localdns discover`).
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
	"syscall"

	"github.com/tiepduong7c9/localdns/internal/server"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

const usage = `localdns — stable names for the machines on your LAN

Usage:
  localdns server [-config f] [-data-dir d] [-listen addr]   run the main node (foreground)
  localdns server token [--rotate]                           print / rotate the join token
  localdns server join-command [--server-addr a] [--no-server]
                                                             print the agent install command
                                                             (curl … | sh) and the join token to paste
  localdns agent [-config f] [-state-dir d] [-server addr]   run the agent (foreground); without a
        [-join-token t] [-name n] [-ip a] [-listen addr] [-mode m] [-v]   server it finds the main node by broadcast
  localdns agent --cleanup                                   undo every system DNS change (root)
  localdns install [agent] [--join-token t] [--server host[:port]] [--name n] [--mode m] [--ip a]
                                                             write agent.conf, install + start the
                                                             launchd/systemd service (root); without
                                                             --server the agent discovers the main node;
                                                             without --join-token it shows a code to
                                                             approve on the main node, then confirm with y
                                                             (--approve: even if stdin is no terminal)
  localdns join [--state-dir d] [--server a] [--name n]      join by approval without installing the
                                                             service (node key → state dir; for
                                                             unprivileged localdns agent -state-dir d)
  localdns uninstall [--purge]                               stop + remove the service and every DNS
                                                             change; --purge also deletes config/state (root)

  localdns status [--state-dir d]                            local agent status, plus the main
                                                             node's status if an admin token is found
  localdns discover [--join-token t | --any] [--target ip[:port]] [--port p] [--wait 3s]
                                                             broadcast once and list the main nodes that
                                                             answer (fingerprint match, TLS check)
  localdns resolve <name> [--type A] [--tcp] [--dns addr]    ask the agent's DNS responder directly
                                                             (bare names get the suffix: test-vm1 → test-vm1.lan)
  localdns names ls                                          list all names (auto + manual)
  localdns names add <name> <ip> [--comment c] [--force]     add or replace a custom name
  localdns names rm <name>                                   remove a custom name
  localdns nodes ls                                          list registered nodes
  localdns nodes rename <id|name> <new-name>                 rename a node
  localdns nodes rm <id|name>                                remove a node (its key stops working)
  localdns pending                                           list machines waiting to join by approval
  localdns approve <code> [--name n]                         let the machine showing <code> join
  localdns deny <code>                                       refuse a join request
  localdns version

Admin commands talk to the main node's API. Options:
  --server host[:port]      main node (default 127.0.0.1:7053, env LOCALDNS_SERVER)
  --admin-token-file f      admin token file (env LOCALDNS_ADMIN_TOKEN holds the token itself)
  --data-dir d              read admin.token from here (default: the server's data dir)

The agent reads /etc/localdns/agent.conf (server, join_token, name, ip, mode, state_dir, …)
if it exists; flags override it. With server empty it broadcasts on UDP 7054 for the main node,
accepts only the server whose TLS certificate matches the join token, and remembers it. As root it points the OS resolver at itself (mode auto:
macOS /etc/resolver + search domain, Linux systemd-resolved, else /etc/hosts) and undoes
that when it stops. Commands that need root print the exact sudo command; they never run sudo.
Unprivileged runs (-state-dir or LOCALDNS_STATE_DIR) change nothing system-wide; on Linux the
default DNS address 127.0.0.153:53 needs root, so use e.g. -listen 127.0.0.153:5335 instead.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the CLI and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "server":
		if len(rest) > 0 && rest[0] == "token" {
			err = cmdServerToken(rest[1:], stdout)
		} else if len(rest) > 0 && rest[0] == "join-command" {
			err = cmdServerJoinCommand(rest[1:], stdout)
		} else {
			err = cmdServer(rest, stderr)
		}
	case "agent":
		err = cmdAgent(rest, stdout, stderr)
	case "install":
		err = cmdInstall(rest, stdout)
	case "uninstall":
		err = cmdUninstall(rest, stdout)
	case "status":
		err = cmdStatus(rest, stdout)
	case "resolve":
		err = cmdResolve(rest, stdout)
	case "discover":
		err = cmdDiscover(rest, stdout)
	case "names":
		err = cmdNames(rest, stdout)
	case "nodes":
		err = cmdNodes(rest, stdout)
	case "join":
		err = cmdJoin(rest, stdout)
	case "pending":
		err = cmdPending(rest, stdout)
	case "approve":
		err = cmdApprove(rest, stdout)
	case "deny":
		err = cmdDeny(rest, stdout)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "localdns", version)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "localdns: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "localdns: %v\n", err)
		return 2
	default:
		fmt.Fprintf(stderr, "localdns: %v\n", err)
		return 1
	}
}

type usageError string

func (e usageError) Error() string { return string(e) }

// parseArgs parses flags that may appear before, between or after
// positional arguments ("names add plex 1.2.3.4 --comment tv").
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError(err.Error())
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// serverConfig builds the server config: defaults < config file < flags.
// Without -config, <data-dir>/server.conf is used if it exists.
func serverConfig(configPath, dataDir string, set map[string]bool) (server.Config, error) {
	cfg := server.DefaultConfig()
	if set["data-dir"] {
		cfg.DataDir = dataDir
	}
	if configPath == "" {
		if p := filepath.Join(cfg.DataDir, "server.conf"); fileExists(p) {
			configPath = p
		}
	}
	if configPath != "" {
		if err := server.LoadConfigFile(configPath, &cfg); err != nil {
			return cfg, err
		}
		if set["data-dir"] {
			cfg.DataDir = dataDir
		}
	}
	return cfg, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func flagsSet(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

func cmdServer(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	configPath := fs.String("config", "", "config file (default: <data-dir>/server.conf if present)")
	dataDir := fs.String("data-dir", server.DefaultDataDir(), "data directory")
	listen := fs.String("listen", "", "API listen address (default :7053)")
	verbose := fs.Bool("v", false, "debug logging")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError(fmt.Sprintf("server: unexpected argument %q", pos[0]))
	}
	set := flagsSet(fs)
	cfg, err := serverConfig(*configPath, *dataDir, set)
	if err != nil {
		return err
	}
	if set["listen"] {
		cfg.Listen = *listen
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	s, err := server.New(cfg, version, log)
	if err != nil {
		return err
	}
	log.Info("join token for agents: run `localdns server token` (keep it secret)")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.ListenAndServe(ctx)
}

func cmdServerToken(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server token", flag.ContinueOnError)
	rotate := fs.Bool("rotate", false, "create a new join token (existing nodes keep working)")
	configPath := fs.String("config", "", "server config file")
	var af adminFlags
	af.register(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError(fmt.Sprintf("server token: unexpected argument %q", pos[0]))
	}
	set := flagsSet(fs)
	cfg, err := serverConfig(*configPath, af.dataDir, set)
	if err != nil {
		return err
	}
	af.dataDir = cfg.DataDir

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if !*rotate {
		tok, err := currentJoinToken(ctx, cfg, &af)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, tok)
		return nil
	}
	c, err := af.client()
	if err != nil {
		return err
	}
	tok, err := c.RotateJoinToken(ctx)
	if err != nil {
		return fmt.Errorf("rotate (the server must be running): %w", err)
	}
	fmt.Fprintln(stdout, tok)
	return nil
}

// currentJoinToken reads the join token from the data dir on the server
// host (works while the server is stopped), else asks the API.
func currentJoinToken(ctx context.Context, cfg server.Config, af *adminFlags) (string, error) {
	if t, err := server.ReadTokenFile(filepath.Join(cfg.DataDir, server.JoinTokenFile), token.Join); err == nil {
		return t.String(), nil
	}
	c, err := af.client()
	if err != nil {
		return "", err
	}
	return c.JoinToken(ctx)
}
