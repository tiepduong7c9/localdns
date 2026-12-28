package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/fsutil"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
)

// Files in the agent state dir.
const (
	StateFile  = "agent.json"  // node ID + node key (0600)
	CacheFile  = "map.json"    // last map from the server (0644; names and LAN IPs only)
	StatusFile = "status.json" // live status for `localdns status` (0644)
)

const stateFormat = 1

// persisted is agent.json. It holds the node key, so it is written 0600.
type persisted struct {
	Format        int    `json:"format"`
	NodeID        string `json:"node_id"`
	NodeKey       string `json:"node_key,omitempty"`
	Server        string `json:"server,omitempty"`         // last server address used (registration or discovery)
	ServerFP      string `json:"server_fp,omitempty"`      // fingerprint Server was verified against; discovery reuses Server only if it matches the pinned one
	PinnedFP      string `json:"pinned_fp,omitempty"`      // certificate pinned when the node joined by approval (used when there is no join token)
	RequestedName string `json:"requested_name,omitempty"` // `name` from the config at registration
	Name          string `json:"name,omitempty"`           // assigned name
	Preferred     string `json:"preferred,omitempty"`
	MainNode      bool   `json:"main_node,omitempty"` // linked to the main node's own record (agent on the main node)
	MainIP        string `json:"main_ip,omitempty"`   // the IP the server keeps for that record
}

func newNodeID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// loadState reads agent.json; it tightens its mode to 0600 if needed.
func loadState(path string) (persisted, error) {
	var p persisted
	data, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("%s: %w (delete it to register as a new node)", path, err)
	}
	if p.Format != stateFormat || len(p.NodeID) != 32 {
		return p, fmt.Errorf("%s: unknown format or bad node_id (delete it to register as a new node)", path)
	}
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return p, fmt.Errorf("%s holds the node key and is readable by others; chmod failed: %w", path, err)
		}
	}
	return p, nil
}

func saveState(path string, p persisted) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(data, '\n'), 0o600)
}

// loadCache reads map.json and drops invalid records.
func loadCache(path string) (*api.Map, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var m api.Map
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path, err)
	}
	clean, dropped := sanitizeMap(&m)
	if clean == nil {
		return nil, 0, fmt.Errorf("%s: invalid suffix %q", path, m.Suffix)
	}
	return clean, dropped, nil
}

func saveCache(path string, m *api.Map) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(data, '\n'), 0o644)
}

func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(data, '\n'), 0o644)
}

// How a node joined (Status.Joined).
const (
	JoinedToken    = "token"    // join token in agent.conf (pins the certificate)
	JoinedApproval = "approval" // join by approval; certificate pinned in agent.json
)

// Status is the agent's live status. The agent writes it to status.json
// (atomically) on every change and at least once per StatusIntervalS;
// `localdns status` reads it.
type Status struct {
	Version         string    `json:"version"`
	PID             int       `json:"pid"`
	Running         bool      `json:"running"` // false after a clean stop
	Started         time.Time `json:"started"`
	Updated         time.Time `json:"updated"`
	StatusIntervalS int       `json:"status_interval_s"` // rewritten at least this often while running
	StateDir        string    `json:"state_dir"`
	Joined          string    `json:"joined,omitempty"` // token | approval: how the main node's certificate is pinned

	Server           string    `json:"server"`
	ServerSource     string    `json:"server_source,omitempty"` // configured | discovered | remembered
	Connected        bool      `json:"connected"`               // last request reached the server
	LastContact      time.Time `json:"last_contact,omitzero"`
	UnreachableSince time.Time `json:"unreachable_since,omitzero"`
	LastError        string    `json:"last_error,omitempty"`

	NodeID     string `json:"node_id"`
	Registered bool   `json:"registered"` // holds a node key
	Name       string `json:"name,omitempty"`
	FQDN       string `json:"fqdn,omitempty"`
	Preferred  string `json:"preferred,omitempty"`
	IP         string `json:"ip,omitempty"`
	MainNode   bool   `json:"main_node,omitempty"` // this agent runs on the main node and shares its own record

	Suffix     string    `json:"suffix"`
	MapEpoch   string    `json:"map_epoch,omitempty"`
	MapVersion int64     `json:"map_version"`
	Records    int       `json:"records"`
	LastSync   time.Time `json:"last_sync,omitzero"` // last map received from the server
	FromCache  bool      `json:"from_cache"`         // serving the on-disk cache; no map from the server yet in this run

	Discovery *DiscoveryStatus `json:"discovery,omitempty"` // nil when server is configured (discovery off)

	DNS *DNSStatus     `json:"dns,omitempty"` // local DNS responder; nil if the agent runs without one
	OS  *sysdns.Status `json:"os,omitempty"`  // OS integration (M4); nil if the agent makes no system changes

	Warnings []string `json:"warnings,omitempty"`
}

// How the agent got its server address (Status.ServerSource).
const (
	SourceConfigured = "configured" // `server` in agent.conf / -server
	SourceDiscovered = "discovered" // found by broadcast in this run
	SourceRemembered = "remembered" // found by broadcast earlier, saved in agent.json
)

// Discovery states (DiscoveryStatus.State).
const (
	DiscIdle          = "idle"
	DiscSearching     = "searching"     // first search, no address yet
	DiscFound         = "found"         // the last round found a verified server
	DiscRemembered    = "remembered"    // using the saved address; no round needed
	DiscFailed        = "failed"        // the last round found nothing usable
	DiscRediscovering = "rediscovering" // the server stopped answering; searching again
)

// DiscoveryStatus describes discovery (DESIGN.md §7) when no server is configured.
type DiscoveryStatus struct {
	State     string    `json:"state"`
	Port      int       `json:"port"`   // UDP port queried
	Rounds    int       `json:"rounds"` // rounds run in this agent run
	LastRound time.Time `json:"last_round,omitzero"`
	LastFound time.Time `json:"last_found,omitzero"`
	Found     string    `json:"found,omitempty"` // address the last successful round chose
	LastError string    `json:"last_error,omitempty"`
	NextRound time.Time `json:"next_round,omitzero"` // when the next retry is due
}

// ReadStatus reads status.json from an agent state dir. The error wraps
// os.ErrNotExist if no agent has run with this state dir.
func ReadStatus(stateDir string) (Status, error) {
	var st Status
	data, err := os.ReadFile(filepath.Join(stateDir, StatusFile))
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("%s: %w", StatusFile, err)
	}
	return st, nil
}

// Liveness classifies a status read from disk.
type Liveness int

const (
	Alive   Liveness = iota // running and the status is fresh
	Stopped                 // stopped cleanly
	Dead                    // marked running but the process is gone (crash, kill -9)
	Stale                   // process exists but has not updated the status in time
)

func (l Liveness) String() string {
	return [...]string{"running", "stopped", "not running (exited without cleanup)", "not responding"}[l]
}

// Liveness decides whether the agent that wrote st is still alive.
func (st Status) Liveness(now time.Time) Liveness {
	if !st.Running {
		return Stopped
	}
	if !processAlive(st.PID) {
		return Dead
	}
	limit := 3*time.Duration(st.StatusIntervalS)*time.Second + 10*time.Second
	if now.Sub(st.Updated) > limit {
		return Stale
	}
	return Alive
}
