package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/config"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/names"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// DefaultConfigPath is where `localdns agent` looks for its config file.
const DefaultConfigPath = "/etc/localdns/agent.conf"

// Modes (DESIGN.md §9): how the agent hooks into the OS resolver (M4).
const (
	ModeAuto     = sysdns.ModeAuto     // resolver where supported, else hosts
	ModeResolver = sysdns.ModeResolver // macOS /etc/resolver + search domain; Linux systemd-resolved
	ModeHosts    = sysdns.ModeHosts    // managed block in /etc/hosts
	ModeOff      = sysdns.ModeOff      // no system changes (development, tests)
)

// Config is the agent configuration (agent.conf).
type Config struct {
	Server          string        // main node "host[:port]"; empty = find it by broadcast (discovery, M5)
	JoinToken       string        // ldj1-… (pins the server certificate); empty after a join by approval (the pin is in agent.json)
	Name            string        // requested name; empty = normalised hostname
	Suffix          string        // expected suffix; the server's value wins
	Mode            string        // auto | resolver | hosts | off (OS integration, M4)
	Listen          string        // DNS responder address, loopback IP:port; empty = DefaultListen()
	Heartbeat       time.Duration // 0 = interval told by the server (30s); capped at the server's value
	KeepHostsOnStop bool          // hosts mode: leave the block in /etc/hosts on a clean stop
	SearchFirst     bool          // macOS: put the suffix first in the search list (default true)
	StateDir        string        // agent.json, map.json, status.json
	IP              string        // fixed LAN IPv4 to register; empty = auto-detect
	DiscoveryPort   int           // main node's discovery port (UDP), default 7054; used only without Server
}

// Agent state dirs on Linux. Since v0.2 the agent has its own dir, so it
// never shares the main node's data dir (/var/lib/localdns: owned by the
// server's user, mode 0700, the only path its sandboxed unit may write)
// when both run on one machine. Agents installed before keep using the
// legacy dir (their identity is in it): see linuxStateDir.
const (
	LinuxStateDir       = "/var/lib/localdns-agent"
	LegacyLinuxStateDir = "/var/lib/localdns"
	DarwinStateDir      = "/Library/Application Support/localdns"
)

// DefaultStateDir is the platform's agent state dir. LOCALDNS_STATE_DIR
// overrides it (unprivileged runs, tests).
func DefaultStateDir() string {
	if d := os.Getenv("LOCALDNS_STATE_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "darwin" {
		return DarwinStateDir
	}
	return linuxStateDir("/")
}

// preferredStateDir is DefaultStateDir without the legacy fallback: what a
// new installation uses. install writes state_dir to agent.conf whenever
// the dir differs from it, so a legacy agent gets its dir pinned.
func preferredStateDir() string {
	if d := os.Getenv("LOCALDNS_STATE_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "darwin" {
		return DarwinStateDir
	}
	return LinuxStateDir
}

// linuxStateDir returns LinuxStateDir, or the legacy dir if an agent
// identity or installation is there and none in the new dir (an agent
// installed by an earlier version keeps its node ID). The main node's own
// files (state.json, tokens) do not count. root is "/" except in tests.
func linuxStateDir(root string) string {
	has := func(dir, file string) bool {
		_, err := os.Stat(filepath.Join(root, dir, file))
		return err == nil
	}
	if has(LinuxStateDir, StateFile) {
		return LinuxStateDir
	}
	for _, f := range []string{StateFile, installManifest} {
		if has(LegacyLinuxStateDir, f) {
			return LegacyLinuxStateDir
		}
	}
	return LinuxStateDir
}

// installManifest is service.ManifestFile (install.json; not imported to
// avoid a dependency cycle).
const installManifest = "install.json"

// DefaultConfig returns the built-in defaults.
func DefaultConfig() Config {
	return Config{Suffix: "lan", Mode: ModeAuto, StateDir: DefaultStateDir(), SearchFirst: true, DiscoveryPort: discovery.DefaultPort}
}

// LoadConfigFile applies an agent.conf file on top of c. Unknown keys are an error.
func LoadConfigFile(path string, c *Config) error {
	v, err := config.ParseFile(path)
	if err != nil {
		return err
	}
	b := config.Bind(v)
	b.String("server", &c.Server)
	b.String("join_token", &c.JoinToken)
	b.String("name", &c.Name)
	b.String("suffix", &c.Suffix)
	b.String("mode", &c.Mode)
	b.String("listen", &c.Listen)
	b.Duration("heartbeat", &c.Heartbeat)
	b.Bool("keep_hosts_on_stop", &c.KeepHostsOnStop)
	b.Bool("search_first", &c.SearchFirst)
	b.String("state_dir", &c.StateDir)
	b.String("ip", &c.IP)
	b.Int("discovery_port", &c.DiscoveryPort)
	if err := b.Err(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// FormatConfig renders c as an agent.conf file (`localdns install`).
// Optional keys are written only when set; LoadConfigFile reads it back.
func FormatConfig(c Config) string {
	var b strings.Builder
	b.WriteString("# localdns agent configuration (written by `localdns install`; keep it 0600: it holds the join token)\n")
	if c.JoinToken == "" {
		b.WriteString("# join_token is empty: this node joined by approval; its node key and the main node's pinned certificate are in agent.json\n")
	}
	kv := func(k, v string) { fmt.Fprintf(&b, "%-18s = %s\n", k, strconv.Quote(v)) }
	if c.Server == "" {
		b.WriteString("# server is empty: the agent finds the main node by UDP broadcast and remembers it\n")
	}
	kv("server", c.Server)
	kv("join_token", c.JoinToken)
	kv("suffix", c.Suffix)
	kv("mode", c.Mode)
	if c.Name != "" {
		kv("name", c.Name)
	}
	if c.Listen != "" {
		kv("listen", c.Listen)
	}
	if c.IP != "" {
		kv("ip", c.IP)
	}
	if c.Heartbeat > 0 {
		fmt.Fprintf(&b, "%-18s = %s\n", "heartbeat", c.Heartbeat)
	}
	if c.StateDir != "" && c.StateDir != preferredStateDir() {
		kv("state_dir", c.StateDir)
	}
	if c.DiscoveryPort != 0 && c.DiscoveryPort != discovery.DefaultPort {
		fmt.Fprintf(&b, "%-18s = %d\n", "discovery_port", c.DiscoveryPort)
	}
	fmt.Fprintf(&b, "%-18s = %t\n", "keep_hosts_on_stop", c.KeepHostsOnStop)
	fmt.Fprintf(&b, "%-18s = %t\n", "search_first", c.SearchFirst)
	return b.String()
}

// ErrNoServer is returned when no main node address is known: server is
// not set and the agent has not discovered one yet.
var ErrNoServer = errors.New("main node address unknown: server is not set and none was discovered yet (set server = \"<main-node-ip>:7053\" or let the agent run discovery first)")

// Validate checks the config.
func (c *Config) Validate() error {
	// An empty join_token is valid here: a node that joined by approval
	// has its pinned certificate in agent.json (agent.New checks).
	if c.JoinToken != "" {
		if _, err := token.Parse(c.JoinToken, token.Join); err != nil {
			return fmt.Errorf("join_token: %w", err)
		}
	}
	if c.DiscoveryPort < 1 || c.DiscoveryPort > 65535 {
		return fmt.Errorf("discovery_port: %d is not a port number", c.DiscoveryPort)
	}
	if err := names.ValidSuffix(c.Suffix); err != nil {
		return fmt.Errorf("suffix: %w", err)
	}
	if c.Name != "" {
		if _, err := names.Canonical(c.Name, c.Suffix, false); err != nil {
			return fmt.Errorf("name: %w", err)
		}
	}
	switch c.Mode {
	case ModeAuto, ModeResolver, ModeHosts, ModeOff:
	default:
		return fmt.Errorf("mode: %q is not auto, resolver, hosts or off", c.Mode)
	}
	if c.Listen != "" {
		if err := ValidateListen(c.Listen); err != nil {
			return err
		}
	}
	if c.Heartbeat != 0 && c.Heartbeat < time.Second {
		return errors.New("heartbeat must be at least 1s")
	}
	if c.StateDir == "" {
		return errors.New("state_dir is empty")
	}
	if c.IP != "" {
		ip, err := netip.ParseAddr(c.IP)
		if err != nil || !ip.Unmap().Is4() {
			return fmt.Errorf("ip: %q is not an IPv4 address", c.IP)
		}
	}
	return nil
}

// withDefaultPort adds the API port to "host" if it has none.
func withDefaultPort(server string) string {
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, strconv.Itoa(api.DefaultPort))
	}
	return server
}
