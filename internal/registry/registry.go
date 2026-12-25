// Package registry holds the main node's state: nodes, custom names and the
// map version. It enforces the naming and conflict rules (DESIGN.md §3) and
// persists everything to one JSON file.
//
// All methods are safe for concurrent use.
package registry

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/fsutil"
	"github.com/tiepduong7c9/localdns/internal/names"
)

// Errors returned by the registry (possibly wrapped with details).
var (
	ErrInvalid  = names.ErrInvalid
	ErrConflict = errors.New("name conflict")
	ErrNotFound = errors.New("not found")
)

// Defaults for Options.
const (
	DefaultExpiry       = 30 * 24 * time.Hour
	DefaultOfflineAfter = 90 * time.Second // 3 × 30 s heartbeat
	TTL                 = 10               // DNS TTL in the map, seconds
)

// Node is a machine that registered itself (or the main node with register_self).
type Node struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`      // assigned label
	Preferred string     `json:"preferred"` // label the node asked for / derived from its hostname
	Hostname  string     `json:"hostname"`
	IP        netip.Addr `json:"ip"`
	OS        string     `json:"os,omitempty"`
	Version   string     `json:"version,omitempty"`
	KeyHash   []byte     `json:"key_hash,omitempty"` // a self node has one only while an agent is linked to it
	Self      bool       `json:"self,omitempty"`
	Created   time.Time  `json:"created"`
	LastSeen  time.Time  `json:"last_seen"`
}

// Name is a custom, admin-managed name.
type Name struct {
	Name    string     `json:"name"`
	IP      netip.Addr `json:"ip"`
	Comment string     `json:"comment,omitempty"`
	Created time.Time  `json:"created"`
	Updated time.Time  `json:"updated"`
}

// state is what is written to state.json.
type state struct {
	Format  int              `json:"format"`
	Epoch   string           `json:"epoch"`
	Version int64            `json:"version"`
	Nodes   map[string]*Node `json:"nodes"`
	Names   map[string]*Name `json:"names"`
}

const stateFormat = 1

// Options configure a Registry.
type Options struct {
	Path         string // state file; "" keeps state in memory only (tests)
	Suffix       string // DNS suffix, e.g. "lan"
	Expiry       time.Duration
	OfflineAfter time.Duration
	Now          func() time.Time
}

// Registry is the main node's state.
type Registry struct {
	opts Options

	mu      sync.Mutex
	st      state
	byKey   map[[32]byte]string // node key hash → node ID
	online  map[string]bool     // online status as of the last map version
	changed chan struct{}       // closed and replaced on every version bump
	dirty   bool                // unsaved changes that don't affect the map (last-seen)
}

// Open loads the state file, or starts a new state (with a new epoch) if it
// does not exist. A corrupt state file is an error, never silently replaced.
func Open(opts Options) (*Registry, error) {
	if opts.Expiry <= 0 {
		opts.Expiry = DefaultExpiry
	}
	if opts.OfflineAfter <= 0 {
		opts.OfflineAfter = DefaultOfflineAfter
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := names.ValidSuffix(opts.Suffix); err != nil {
		return nil, fmt.Errorf("suffix: %w", err)
	}
	r := &Registry{opts: opts, changed: make(chan struct{})}

	data, err := os.ReadFile(opts.Path)
	switch {
	case opts.Path == "" || errors.Is(err, os.ErrNotExist):
		r.st = state{Format: stateFormat, Epoch: randomHex(16), Version: 1,
			Nodes: map[string]*Node{}, Names: map[string]*Name{}}
		if err := r.save(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(data, &r.st); err != nil {
			return nil, fmt.Errorf("parse %s: %w", opts.Path, err)
		}
		if r.st.Format != stateFormat || r.st.Epoch == "" {
			return nil, fmt.Errorf("%s: unsupported state format %d", opts.Path, r.st.Format)
		}
		if r.st.Nodes == nil {
			r.st.Nodes = map[string]*Node{}
		}
		if r.st.Names == nil {
			r.st.Names = map[string]*Name{}
		}
	}
	r.byKey = map[[32]byte]string{}
	r.online = map[string]bool{}
	now := r.opts.Now()
	for id, n := range r.st.Nodes {
		if len(n.KeyHash) == 32 {
			r.byKey[[32]byte(n.KeyHash)] = id
		}
		r.online[id] = r.isOnline(n, now)
	}
	return r, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// NewNodeID returns a random node ID (128 bits, hex).
func NewNodeID() string { return randomHex(16) }

func validNodeID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// validNodeIP accepts unicast IPv4 addresses usable by other machines.
func validNodeIP(ip netip.Addr) error {
	ip = ip.Unmap()
	switch {
	case !ip.Is4():
		return fmt.Errorf("%w: %q is not an IPv4 address (IPv6 is not supported yet)", ErrInvalid, ip)
	case ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return fmt.Errorf("%w: %s is not a usable LAN address", ErrInvalid, ip)
	}
	return nil
}

// validManualIP accepts any IPv4 address except 0.0.0.0 (an admin may
// legitimately point a name at loopback).
func validManualIP(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsUnspecified() {
		return fmt.Errorf("%w: %q is not a usable IPv4 address", ErrInvalid, ip)
	}
	return nil
}

func (r *Registry) isOnline(n *Node, now time.Time) bool {
	return n.Self || now.Sub(n.LastSeen) <= r.opts.OfflineAfter
}

func (r *Registry) isExpired(n *Node, now time.Time) bool {
	return !n.Self && now.Sub(n.LastSeen) > r.opts.Expiry
}

// nodeByName returns the node holding name, if any.
func (r *Registry) nodeByName(name string) *Node {
	for _, n := range r.st.Nodes {
		if n.Name == name {
			return n
		}
	}
	return nil
}

// isFree reports whether a node with ID exceptID may take name. Names held
// by expired nodes count as free (rule 4).
func (r *Registry) isFree(name, exceptID string, now time.Time) bool {
	if _, ok := r.st.Names[name]; ok {
		return false
	}
	h := r.nodeByName(name)
	return h == nil || h.ID == exceptID || r.isExpired(h, now)
}

// claim gives name to node id, deleting an expired previous holder.
func (r *Registry) claim(name, id string, now time.Time) {
	if h := r.nodeByName(name); h != nil && h.ID != id && r.isExpired(h, now) {
		r.deleteNode(h)
	}
}

// freeName returns base or the first free base-2, base-3, … (rule 3).
func (r *Registry) freeName(base, exceptID string, now time.Time) string {
	if r.isFree(base, exceptID, now) {
		return base
	}
	for i := 2; ; i++ {
		if c := names.WithNumber(base, i); r.isFree(c, exceptID, now) {
			return c
		}
	}
}

func (r *Registry) deleteNode(n *Node) {
	if len(n.KeyHash) == 32 {
		delete(r.byKey, [32]byte(n.KeyHash))
	}
	delete(r.st.Nodes, n.ID)
	delete(r.online, n.ID)
}

// bump increments the map version, wakes all watchers and saves the state.
func (r *Registry) bump() error {
	r.st.Version++
	close(r.changed)
	r.changed = make(chan struct{})
	return r.save()
}

func (r *Registry) save() error {
	r.dirty = true
	if r.opts.Path == "" {
		r.dirty = false
		return nil
	}
	data, err := json.MarshalIndent(&r.st, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(r.opts.Path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("save state: %w", err) // stays dirty; retried by Flush
	}
	r.dirty = false
	return nil
}

// Flush writes pending changes (such as last-seen times) to disk.
func (r *Registry) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.dirty {
		return nil
	}
	return r.save()
}

// Epoch returns the state's epoch.
func (r *Registry) Epoch() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.st.Epoch
}

// Suffix returns the configured DNS suffix.
func (r *Registry) Suffix() string { return r.opts.Suffix }

// Warning describes why a node did not get its preferred name ("" if it did).
func Warning(n *Node) string {
	if n.Name == n.Preferred {
		return ""
	}
	return fmt.Sprintf("name %q is taken; node %s (hostname %q) was given %q", n.Preferred, shortID(n.ID), n.Hostname, n.Name)
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// RegisterParams is a node's registration request.
type RegisterParams struct {
	NodeID        string
	Hostname      string
	RequestedName string // "" = derive from Hostname
	IP            netip.Addr
	OS, Version   string
	KeyHash       [32]byte // hash of the newly issued node key

	// Local means the request came from the main node's own machine (an
	// agent next to the server). If the main node has a self record
	// (register_self), the agent is linked to it instead of becoming a node
	// of its own: see linkSelfLocked.
	Local bool
}

// Register adds a node or re-registers an existing one with a new key.
// A re-registering node keeps its name unless it now asks for a different
// preferred name. It returns a copy of the node and the map version.
func (r *Registry) Register(p RegisterParams) (Node, int64, error) {
	if !validNodeID(p.NodeID) {
		return Node{}, 0, fmt.Errorf("%w: node_id must be 32 lowercase hex characters", ErrInvalid)
	}
	if p.Local {
		r.mu.Lock()
		self := r.selfLocked()
		if self != nil {
			defer r.mu.Unlock()
			return r.linkSelfLocked(self, p)
		}
		r.mu.Unlock()
	}
	if err := validNodeIP(p.IP); err != nil {
		return Node{}, 0, err
	}
	p.IP = p.IP.Unmap()
	var preferred string
	if p.RequestedName != "" {
		var err error
		if preferred, err = names.Canonical(p.RequestedName, r.opts.Suffix, false); err != nil {
			return Node{}, 0, err
		}
	} else if preferred = names.NormalizeHostname(p.Hostname); preferred == "" {
		preferred = "node-" + p.NodeID[:6]
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.opts.Now()
	n := r.st.Nodes[p.NodeID]
	mapChanged := false
	if n == nil {
		n = &Node{ID: p.NodeID, Created: now}
		r.st.Nodes[n.ID] = n
		mapChanged = true
	} else {
		if n.Self {
			return Node{}, 0, fmt.Errorf("%w: node ID belongs to the main node", ErrConflict)
		}
		if len(n.KeyHash) == 32 {
			delete(r.byKey, [32]byte(n.KeyHash))
		}
		mapChanged = n.IP != p.IP || !r.online[n.ID]
	}
	if n.Name == "" || preferred != n.Preferred {
		name := r.freeName(preferred, n.ID, now)
		r.claim(name, n.ID, now)
		mapChanged = mapChanged || name != n.Name
		n.Name, n.Preferred = name, preferred
	}
	n.Hostname, n.IP, n.OS, n.Version = p.Hostname, p.IP, p.OS, p.Version
	n.KeyHash = p.KeyHash[:]
	n.LastSeen = now
	r.byKey[p.KeyHash] = n.ID
	r.online[n.ID] = true

	var err error
	if mapChanged {
		err = r.bump()
	} else {
		err = r.save()
	}
	return *n, r.st.Version, err
}

// selfLocked returns the main node's own record, if any. Caller holds r.mu.
func (r *Registry) selfLocked() *Node {
	for _, n := range r.st.Nodes {
		if n.Self {
			return n
		}
	}
	return nil
}

// Linked reports whether n is the main node's own record with an agent
// linked to it.
func Linked(n *Node) bool { return n.Self && len(n.KeyHash) == 32 }

// linkSelfLocked links an agent running on the main node's machine to the
// main node's own record, so the machine has one name, not two ("hub" and
// "hub-2"). The self record takes the agent's node ID (map records carry
// node IDs, so the agent recognises its own record and follows renames)
// and its node key. Name and IP stay under the server's control
// (self_name, self_ip): the agent's requested name, hostname and reported
// IP are ignored. A separate record the agent had before (registered by an
// older version, e.g. as "hub-2") is merged away. If another agent was
// linked before (reinstalled with a new identity), the newest one wins.
// The link survives restarts (EnsureSelf keeps ID and key) and ends on
// Deregister (the record stays) or when register_self is turned off.
// Caller holds r.mu.
func (r *Registry) linkSelfLocked(self *Node, p RegisterParams) (Node, int64, error) {
	now := r.opts.Now()
	mapChanged := false
	if len(self.KeyHash) == 32 {
		delete(r.byKey, [32]byte(self.KeyHash))
	}
	if self.ID != p.NodeID {
		if old := r.st.Nodes[p.NodeID]; old != nil {
			r.deleteNode(old)
		}
		delete(r.st.Nodes, self.ID)
		delete(r.online, self.ID)
		self.ID = p.NodeID
		r.st.Nodes[self.ID] = self
		mapChanged = true // the record's node ID changed
	}
	self.KeyHash = p.KeyHash[:]
	self.LastSeen = now
	r.byKey[p.KeyHash] = self.ID
	r.online[self.ID] = true
	var err error
	if mapChanged {
		err = r.bump()
	} else {
		err = r.save()
	}
	return *self, r.st.Version, err
}

// Authenticate returns the ID of the node holding the key with this hash.
func (r *Registry) Authenticate(keyHash [32]byte) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.byKey[keyHash]
	return id, ok
}

// Heartbeat records that a node is alive. A changed IP or an offline →
// online transition bumps the map version; otherwise the new last-seen time
// is saved lazily (Flush).
//
// For the main node's own record (an agent linked to it) the reported IP is
// ignored: self_ip / the server's detection decide.
func (r *Registry) Heartbeat(id string, ip netip.Addr, hostname string) (Node, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.st.Nodes[id]
	if n == nil {
		return Node{}, 0, ErrNotFound
	}
	now := r.opts.Now()
	if n.Self {
		n.LastSeen = now
		r.dirty = true
		return *n, r.st.Version, nil
	}
	if err := validNodeIP(ip); err != nil {
		return Node{}, 0, err
	}
	ip = ip.Unmap()
	mapChanged := n.IP != ip || !r.online[id]
	n.IP = ip
	if hostname != "" && hostname != n.Hostname {
		n.Hostname = hostname
		r.dirty = true
	}
	n.LastSeen = now
	r.online[id] = true
	var err error
	if mapChanged {
		err = r.bump()
	} else {
		r.dirty = true
	}
	return *n, r.st.Version, err
}

// Deregister removes the node itself (DELETE /v1/nodes/self). For the main
// node's own record it only unlinks the agent (its key stops working): the
// main node keeps its name.
func (r *Registry) Deregister(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.st.Nodes[id]
	if n == nil {
		return ErrNotFound
	}
	if n.Self {
		if len(n.KeyHash) == 32 {
			delete(r.byKey, [32]byte(n.KeyHash))
		}
		n.KeyHash = nil
		return r.save()
	}
	r.deleteNode(n)
	return r.bump()
}

// mapLocked builds the map. Caller holds r.mu.
func (r *Registry) mapLocked() *api.Map {
	m := &api.Map{Epoch: r.st.Epoch, Version: r.st.Version, Suffix: r.opts.Suffix, TTL: TTL,
		Records: make([]api.Record, 0, len(r.st.Nodes)+len(r.st.Names))}
	for _, n := range r.st.Nodes {
		m.Records = append(m.Records, api.Record{Name: n.Name, IP: n.IP, Source: api.SourceAuto,
			Node: n.ID, Online: r.online[n.ID], LastSeen: n.LastSeen})
	}
	for _, nm := range r.st.Names {
		m.Records = append(m.Records, api.Record{Name: nm.Name, IP: nm.IP, Source: api.SourceManual, Online: true})
	}
	slices.SortFunc(m.Records, func(a, b api.Record) int { return cmp.Compare(a.Name, b.Name) })
	return m
}

// Map returns the current map.
func (r *Registry) Map() *api.Map {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mapLocked()
}

// Watch returns the current map if it is newer than (epoch, since).
// Otherwise it returns nil and a channel that is closed on the next change.
func (r *Registry) Watch(epoch string, since int64) (*api.Map, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if epoch != r.st.Epoch || r.st.Version > since {
		return r.mapLocked(), nil
	}
	return nil, r.changed
}

// Sweep deletes expired nodes, records online → offline transitions (which
// bump the map version) and flushes lazy writes. Call it periodically.
func (r *Registry) Sweep() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.opts.Now()
	changed := false
	for _, n := range r.st.Nodes {
		if r.isExpired(n, now) {
			r.deleteNode(n)
			changed = true
			continue
		}
		if on := r.isOnline(n, now); on != r.online[n.ID] {
			r.online[n.ID] = on
			changed = true
		}
	}
	if changed {
		return r.bump()
	}
	if r.dirty {
		return r.save()
	}
	return nil
}

func (r *Registry) nodeInfo(n *Node) api.NodeInfo {
	return api.NodeInfo{ID: n.ID, Name: n.Name, Preferred: n.Preferred, Hostname: n.Hostname,
		IP: n.IP, OS: n.OS, Version: n.Version, Self: n.Self, Agent: Linked(n), Online: r.online[n.ID],
		Created: n.Created, LastSeen: n.LastSeen, Warning: Warning(n)}
}

// Nodes lists all nodes, sorted by name.
func (r *Registry) Nodes() []api.NodeInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]api.NodeInfo, 0, len(r.st.Nodes))
	for _, n := range r.st.Nodes {
		out = append(out, r.nodeInfo(n))
	}
	slices.SortFunc(out, func(a, b api.NodeInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Node returns one node by ID.
func (r *Registry) Node(id string) (api.NodeInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.st.Nodes[id]
	if n == nil {
		return api.NodeInfo{}, ErrNotFound
	}
	return r.nodeInfo(n), nil
}

// findNode looks a node up by ID, then by name (with or without suffix).
func (r *Registry) findNode(ref string) *Node {
	if n := r.st.Nodes[ref]; n != nil {
		return n
	}
	if name, err := names.Canonical(ref, r.opts.Suffix, false); err == nil {
		return r.nodeByName(name)
	}
	return nil
}

// RenameNode gives a node a new name chosen by the admin. ref is a node ID
// or its current name. The new name becomes the node's preferred name too.
func (r *Registry) RenameNode(ref, newName string) (api.NodeInfo, error) {
	name, err := names.Canonical(newName, r.opts.Suffix, false)
	if err != nil {
		return api.NodeInfo{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.findNode(ref)
	if n == nil {
		return api.NodeInfo{}, ErrNotFound
	}
	now := r.opts.Now()
	if !r.isFree(name, n.ID, now) {
		return api.NodeInfo{}, fmt.Errorf("%w: %q is already in use", ErrConflict, name)
	}
	if n.Name == name && n.Preferred == name {
		return r.nodeInfo(n), nil
	}
	r.claim(name, n.ID, now)
	mapChanged := n.Name != name
	n.Name, n.Preferred = name, name
	if mapChanged {
		err = r.bump()
	} else {
		err = r.save()
	}
	return r.nodeInfo(n), err
}

// DeleteNode removes a node by ID or name; its key stops working.
func (r *Registry) DeleteNode(ref string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.findNode(ref)
	if n == nil {
		return ErrNotFound
	}
	r.deleteNode(n)
	return r.bump()
}

func nameInfo(n *Name) api.NameInfo {
	return api.NameInfo{Name: n.Name, IP: n.IP, Comment: n.Comment, Created: n.Created, Updated: n.Updated}
}

// Names lists the custom names, sorted.
func (r *Registry) Names() []api.NameInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]api.NameInfo, 0, len(r.st.Names))
	for _, n := range r.st.Names {
		out = append(out, nameInfo(n))
	}
	slices.SortFunc(out, func(a, b api.NameInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// PutResult describes the outcome of PutName.
type PutResult struct {
	Name    api.NameInfo
	Created bool
	Renamed *api.NodeInfo // node moved off the name by force
}

// PutName creates or replaces a custom name (rule 2: manual names beat auto
// names). If a node that has not expired holds the name, PutName fails with
// ErrConflict unless force is set; with force the node is renamed to the
// first free name-N. An expired holder is deleted.
func (r *Registry) PutName(name string, ip netip.Addr, comment string, force bool) (PutResult, error) {
	name, err := names.Canonical(name, r.opts.Suffix, true)
	if err != nil {
		return PutResult{}, err
	}
	if err := validManualIP(ip); err != nil {
		return PutResult{}, err
	}
	ip = ip.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.opts.Now()
	holder := r.nodeByName(name)
	if holder != nil && !r.isExpired(holder, now) && !force {
		return PutResult{}, fmt.Errorf("%w: %q is used by node %s (hostname %q); use force to rename the node",
			ErrConflict, name, shortID(holder.ID), holder.Hostname)
	}
	var res PutResult
	if holder != nil && r.isExpired(holder, now) {
		r.deleteNode(holder)
		holder = nil
	}
	nm := r.st.Names[name]
	if nm == nil {
		nm = &Name{Name: name, Created: now}
		r.st.Names[name] = nm
		res.Created = true
	} else if nm.IP == ip && nm.Comment == comment {
		return PutResult{Name: nameInfo(nm)}, nil
	}
	nm.IP, nm.Comment, nm.Updated = ip, comment, now
	if holder != nil {
		holder.Name = r.freeName(name, holder.ID, now)
		r.claim(holder.Name, holder.ID, now)
		info := r.nodeInfo(holder)
		res.Renamed = &info
	}
	res.Name = nameInfo(nm)
	return res, r.bump()
}

// DeleteName removes a custom name.
func (r *Registry) DeleteName(name string) error {
	name, err := names.Canonical(name, r.opts.Suffix, true)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.st.Names[name]; !ok {
		return ErrNotFound
	}
	delete(r.st.Names, name)
	return r.bump()
}

// SelfParams describe the main node registering itself (register_self).
type SelfParams struct {
	Hostname      string
	RequestedName string
	IP            netip.Addr
	OS, Version   string
}

// EnsureSelf creates or updates the main node's own record. The self node
// never expires and is always online; it has a node key only while an agent
// on the same machine is linked to it (linkSelfLocked), and that link is kept.
func (r *Registry) EnsureSelf(p SelfParams) (api.NodeInfo, error) {
	if err := validNodeIP(p.IP); err != nil {
		return api.NodeInfo{}, err
	}
	p.IP = p.IP.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.selfLocked() // keeps the ID and key of a linked agent
	preferred := names.NormalizeHostname(p.Hostname)
	if p.RequestedName != "" {
		var err error
		if preferred, err = names.Canonical(p.RequestedName, r.opts.Suffix, false); err != nil {
			return api.NodeInfo{}, err
		}
	}
	now := r.opts.Now()
	mapChanged := false
	if n == nil {
		n = &Node{ID: NewNodeID(), Self: true, Created: now}
		r.st.Nodes[n.ID] = n
		mapChanged = true
	}
	if preferred == "" {
		preferred = "node-" + n.ID[:6]
	}
	if n.Name == "" || preferred != n.Preferred {
		name := r.freeName(preferred, n.ID, now)
		r.claim(name, n.ID, now)
		n.Name, n.Preferred = name, preferred
		mapChanged = true
	}
	if n.IP != p.IP {
		n.IP = p.IP
		mapChanged = true
	}
	n.Hostname, n.OS, n.Version, n.LastSeen = p.Hostname, p.OS, p.Version, now
	r.online[n.ID] = true
	var err error
	if mapChanged {
		err = r.bump()
	} else {
		err = r.save()
	}
	return r.nodeInfo(n), err
}

// RemoveSelf deletes the main node's own record, if any (register_self = false).
func (r *Registry) RemoveSelf() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.st.Nodes {
		if n.Self {
			r.deleteNode(n)
			return r.bump()
		}
	}
	return nil
}
