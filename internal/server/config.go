package server

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/tiepduong7c9/localdns/internal/config"
	"github.com/tiepduong7c9/localdns/internal/names"
	"github.com/tiepduong7c9/localdns/internal/registry"
)

// Config is the main node's configuration (server.conf).
type Config struct {
	Listen       string        // API address, default ":7053"
	Discovery    string        // discovery address (M5; accepted but unused in M1)
	Advertise    string        // IP:port handed out by discovery; empty = auto
	Suffix       string        // DNS suffix, default "lan"
	DataDir      string        // state.json, tls.*, *.token
	RegisterSelf bool          // give the main node itself a name
	SelfName     string        // default = hostname
	SelfIP       string        // default = advertise IP, else auto-detected LAN IPv4
	NodeExpiry   time.Duration // default 720h
	Heartbeat    time.Duration // interval told to agents, default 30s
}

// DefaultDataDir is the platform's default data dir. LOCALDNS_DATA_DIR
// overrides it (used by the Docker image: /data).
func DefaultDataDir() string {
	if d := os.Getenv("LOCALDNS_DATA_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/localdns"
	}
	return "/var/lib/localdns"
}

// DefaultConfig returns the built-in defaults.
func DefaultConfig() Config {
	return Config{
		Listen:       ":7053",
		Discovery:    ":7054",
		Suffix:       "lan",
		DataDir:      DefaultDataDir(),
		RegisterSelf: true,
		NodeExpiry:   registry.DefaultExpiry,
		Heartbeat:    30 * time.Second,
	}
}

// LoadConfigFile applies a server.conf file on top of c.
func LoadConfigFile(path string, c *Config) error {
	v, err := config.ParseFile(path)
	if err != nil {
		return err
	}
	b := config.Bind(v)
	b.String("listen", &c.Listen)
	b.String("discovery", &c.Discovery)
	b.String("advertise", &c.Advertise)
	b.String("suffix", &c.Suffix)
	b.String("data_dir", &c.DataDir)
	b.Bool("register_self", &c.RegisterSelf)
	b.String("self_name", &c.SelfName)
	b.String("self_ip", &c.SelfIP)
	b.Duration("node_expiry", &c.NodeExpiry)
	b.Duration("heartbeat", &c.Heartbeat)
	if err := b.Err(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Validate checks the config.
func (c *Config) Validate() error {
	if err := names.ValidSuffix(c.Suffix); err != nil {
		return fmt.Errorf("suffix: %w", err)
	}
	if c.DataDir == "" {
		return fmt.Errorf("data_dir is empty")
	}
	if c.Heartbeat < time.Second {
		return fmt.Errorf("heartbeat must be at least 1s")
	}
	if c.NodeExpiry < 3*c.Heartbeat {
		return fmt.Errorf("node_expiry must be at least 3× heartbeat")
	}
	return nil
}
