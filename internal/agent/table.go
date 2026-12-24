package agent

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/names"
)

// Source is the read side of the agent's name table. The DNS responder (M3)
// and the hosts-file writer (M3/M4) consume it; Table implements it.
type Source interface {
	// Lookup finds a name, given with or without the suffix and trailing dot
	// ("test-vm1", "test-vm1.lan", "Test-VM1.lan."). Matching is case-insensitive.
	Lookup(name string) (api.Record, bool)
	// Snapshot returns the current immutable snapshot.
	Snapshot() *Snapshot
	// Watch returns the current snapshot and a channel that is closed when a
	// newer snapshot replaces it. Taking both at once means no change is missed.
	Watch() (*Snapshot, <-chan struct{})
}

// Snapshot is an immutable view of the name table. Do not modify it.
type Snapshot struct {
	Epoch   string       // server epoch of the map ("" if no map yet)
	Version int64        // server map version
	Suffix  string       // DNS suffix (the server's once a map has arrived)
	TTL     int          // DNS TTL in seconds
	Records []api.Record // sorted by name; includes the agent's own record
	byName  map[string]int
}

// Lookup finds a name in the snapshot; see Source.Lookup.
func (s *Snapshot) Lookup(name string) (api.Record, bool) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	n = strings.TrimSuffix(n, "."+s.Suffix)
	i, ok := s.byName[n]
	if !ok {
		return api.Record{}, false
	}
	return s.Records[i], true
}

// Table holds the name map received from the server (or loaded from the
// cache), merged with the agent's own record so the agent always resolves
// its own name with its current IP, even when the server is unreachable.
type Table struct {
	mu       sync.Mutex
	suffix   string   // configured suffix, used until a map arrives
	server   *api.Map // last map from the server or the cache; nil = none
	selfID   string
	selfName string
	selfIP   netip.Addr
	snap     *Snapshot
	changed  chan struct{}
}

var _ Source = (*Table)(nil)

// NewTable returns an empty table.
func NewTable(suffix string) *Table {
	t := &Table{suffix: suffix, changed: make(chan struct{})}
	t.snap = t.build()
	return t
}

// Snapshot implements Source.
func (t *Table) Snapshot() *Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snap
}

// Lookup implements Source.
func (t *Table) Lookup(name string) (api.Record, bool) { return t.Snapshot().Lookup(name) }

// Watch implements Source.
func (t *Table) Watch() (*Snapshot, <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snap, t.changed
}

// ServerVersion returns the epoch and version of the last server map.
func (t *Table) ServerVersion() (string, int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.server == nil {
		return "", 0
	}
	return t.server.Epoch, t.server.Version
}

// SetMap replaces the server map. m must not be modified afterwards.
func (t *Table) SetMap(m *api.Map) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.server = m
	t.rebuild()
}

// SetSelf sets the agent's own node ID, name and current IP. An invalid IP
// or empty name means the own record is not known yet.
func (t *Table) SetSelf(id, name string, ip netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.selfID == id && t.selfName == name && t.selfIP == ip {
		return
	}
	t.selfID, t.selfName, t.selfIP = id, name, ip
	t.rebuild()
}

// rebuild recomputes the snapshot and notifies watchers if it changed.
// Caller holds t.mu.
func (t *Table) rebuild() {
	s := t.build()
	old := t.snap
	if old != nil && old.Epoch == s.Epoch && old.Version == s.Version && old.Suffix == s.Suffix &&
		old.TTL == s.TTL && slices.EqualFunc(old.Records, s.Records, recordEqual) {
		return
	}
	t.snap = s
	close(t.changed)
	t.changed = make(chan struct{})
}

func recordEqual(a, b api.Record) bool {
	return a.Name == b.Name && a.IP == b.IP && a.Source == b.Source && a.Node == b.Node &&
		a.Online == b.Online && a.LastSeen.Equal(b.LastSeen)
}

func (t *Table) build() *Snapshot {
	s := &Snapshot{Suffix: t.suffix, TTL: 10}
	var recs []api.Record
	if m := t.server; m != nil {
		s.Epoch, s.Version, s.Suffix = m.Epoch, m.Version, m.Suffix
		if m.TTL > 0 {
			s.TTL = m.TTL
		}
		recs = make([]api.Record, 0, len(m.Records)+1)
		for _, r := range m.Records {
			// The own record is re-added below with the locally known IP.
			if t.selfID != "" && r.Node == t.selfID && t.selfIP.IsValid() && t.selfName != "" {
				continue
			}
			recs = append(recs, r)
		}
	}
	if t.selfName != "" && t.selfIP.IsValid() {
		taken := slices.ContainsFunc(recs, func(r api.Record) bool { return r.Name == t.selfName })
		if !taken { // if another record holds the name, the server's map is newer: trust it
			recs = append(recs, api.Record{Name: t.selfName, IP: t.selfIP, Source: api.SourceAuto, Node: t.selfID, Online: true})
		}
	}
	slices.SortFunc(recs, func(a, b api.Record) int { return cmp.Compare(a.Name, b.Name) })
	s.Records = recs
	s.byName = make(map[string]int, len(recs))
	for i, r := range recs {
		s.byName[r.Name] = i
	}
	return s
}

// sanitizeMap returns a copy of m without invalid records (bad names, non-IPv4
// addresses) and the number dropped. It returns nil if the suffix is invalid.
func sanitizeMap(m *api.Map) (*api.Map, int) {
	if m == nil || names.ValidSuffix(m.Suffix) != nil {
		return nil, 0
	}
	out := *m
	out.Records = make([]api.Record, 0, len(m.Records))
	seen := make(map[string]bool, len(m.Records))
	for _, r := range m.Records {
		r.IP = r.IP.Unmap()
		if !validRecordName(r.Name) || !r.IP.Is4() || r.IP.IsUnspecified() || seen[r.Name] {
			continue
		}
		seen[r.Name] = true
		out.Records = append(out.Records, r)
	}
	return &out, len(m.Records) - len(out.Records)
}

func validRecordName(n string) bool {
	if n == "" || len(n) > names.MaxFQDN {
		return false
	}
	for l := range strings.SplitSeq(n, ".") {
		if names.ValidLabel(l) != nil {
			return false
		}
	}
	return true
}
