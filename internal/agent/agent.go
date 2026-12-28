// Package agent is the node daemon (`localdns agent`, DESIGN.md §6): it
// registers with the main node, heartbeats, watches its own LAN IP, keeps
// the name map in sync by long-polling, and caches the map on disk so names
// keep working while the main node is unreachable.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/netutil"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// Locator finds the main node's API address ("host:port"): StaticLocator
// for a configured `server`, discovery.Locator (UDP broadcast, verified over
// pinned TLS) when `server` is empty (M5).
type Locator interface {
	Locate(ctx context.Context) (string, error)
}

// StaticLocator always returns the configured address.
type StaticLocator string

// Locate implements Locator.
func (s StaticLocator) Locate(context.Context) (string, error) { return string(s), nil }

// IPSource returns the local IPv4 address that faces the server.
type IPSource func(ctx context.Context, server string) (netip.Addr, error)

// DialIPSource finds the local address the OS would use to reach server by
// "connecting" a UDP socket (no packet is sent). Portable across macOS and Linux.
//
// If that is a loopback address (the main node runs on this machine and
// `server` is 127.0.0.1), it returns the machine's LAN address instead
// (default-route source, else the first private address on a LAN
// interface; netutil.LANIP). Only if none is found does it return the
// loopback address, which the server rejects (status then says to set ip).
func DialIPSource(ctx context.Context, server string) (netip.Addr, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp4", server)
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, fmt.Errorf("unexpected local address %v", c.LocalAddr())
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, fmt.Errorf("bad local address %v", ua.IP)
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		if lan, err := lanIP(ctx); err == nil {
			return lan, nil
		}
	}
	return ip, nil
}

// lanIP finds the machine's LAN address (a variable for tests).
var lanIP = netutil.LANIP

// FixedIPSource always returns ip (config `ip = …`).
func FixedIPSource(ip netip.Addr) IPSource {
	return func(context.Context, string) (netip.Addr, error) { return ip, nil }
}

// Options configures an Agent. Zero values get defaults.
type Options struct {
	Config  Config
	Version string
	Log     *slog.Logger

	// Locator finds the server. Default: StaticLocator(Config.Server), or
	// with an empty Server a discovery.Locator (broadcast on Config.DiscoveryPort).
	// With an empty Server the agent is in discovery mode (remembers the
	// address, rediscovers when it stops answering), whatever Locator is.
	Locator  Locator
	IPSource IPSource               // default FixedIPSource(Config.IP) or DialIPSource
	Hostname func() (string, error) // default os.Hostname

	// DNS creates the local DNS responder (M3). nil = no responder (tests
	// of the sync logic). `localdns agent` passes dnsserver.Factory.
	DNS DNSFactory

	// OS is where the OS integration acts (DESIGN.md §9: resolver config or
	// hosts file, recorded in applied.json). nil = no system changes at all
	// (tests of the sync logic, unprivileged development runs).
	OS *sysdns.Env

	IPCheckInterval time.Duration // default 5s
	OSCheckInterval time.Duration // re-check/re-apply the OS integration, default 30s
	MapWait         time.Duration // long-poll wait, default 55s
	MinBackoff      time.Duration // default 1s
	MaxBackoff      time.Duration // default 30s
	RequestTimeout  time.Duration // register/heartbeat, default 15s

	// Discovery mode (no `server`, DESIGN.md §7): rediscover once the server
	// has been unreachable for RediscoverAfter AND RediscoverFailures
	// requests in a row failed; rounds back off MinBackoff → DiscoveryMaxBackoff.
	RediscoverAfter     time.Duration // default 2m
	RediscoverFailures  int           // default 4
	DiscoveryMaxBackoff time.Duration // default 60s
}

func (o *Options) setDefaults() {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Version == "" {
		o.Version = "dev"
	}
	if o.IPSource == nil {
		if ip, err := netip.ParseAddr(o.Config.IP); err == nil {
			o.IPSource = FixedIPSource(ip.Unmap())
		} else {
			o.IPSource = DialIPSource
		}
	}
	if o.Hostname == nil {
		o.Hostname = os.Hostname
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.IPCheckInterval, 5*time.Second)
	def(&o.OSCheckInterval, 30*time.Second)
	def(&o.MapWait, 55*time.Second)
	def(&o.MinBackoff, time.Second)
	def(&o.MaxBackoff, 30*time.Second)
	def(&o.RequestTimeout, 15*time.Second)
	def(&o.RediscoverAfter, 2*time.Minute)
	def(&o.DiscoveryMaxBackoff, 60*time.Second)
	if o.RediscoverFailures <= 0 {
		o.RediscoverFailures = 4
	}
}

const defaultHeartbeat = 30 * time.Second

// Agent is the node daemon. Create it with New, run it with Run.
type Agent struct {
	opts  Options
	cfg   Config
	log   *slog.Logger
	fp    []byte // pinned server certificate fingerprint (join token, or agent.json after a join by approval)
	table *Table
	dns   DNSService      // nil without Options.DNS
	sys   *sysdns.Manager // OS integration; nil without Options.OS

	statePath, cachePath, statusPath string

	kick chan struct{} // wakes the control loop (buffered 1)

	discover bool   // no configured server: discovery mode
	fpText   string // token.FormatFingerprint(fp), stored with the remembered address

	mu         sync.Mutex
	st         persisted
	server     string         // current server address
	srvChanged chan struct{}  // closed (and replaced) when the server address changes
	failures   int            // consecutive requests that did not reach the server
	base       *client.Client // pinned client, join token
	node       *client.Client // node-key client; nil while unregistered
	ready      chan struct{}  // closed while node != nil
	ip         netip.Addr     // current local IP
	reported   netip.Addr     // last IP the server accepted
	hbInterval time.Duration
	status     Status
	nameWarn   string
	ipWarn     string
	suffixWarn string
	lastWrite  time.Time
	lastDNSQ   uint64 // DNS query count in the last status.json write

	writeMu sync.Mutex // serialises status.json writes
}

// New validates the config, prepares the state dir and loads the node
// identity and the cached map. It does not touch the network.
func New(opts Options) (*Agent, error) {
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	opts.setDefaults()
	if abs, err := filepath.Abs(opts.Config.StateDir); err == nil {
		opts.Config.StateDir = abs
	}
	cfg := opts.Config
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		return nil, fmt.Errorf("state dir: %w (run as root, or point state_dir / -state-dir / LOCALDNS_STATE_DIR at a writable folder)", err)
	}
	statePath := filepath.Join(cfg.StateDir, StateFile)
	// Nothing is created on disk until everything that can fail has been
	// checked (responder bind, OS integration settings): a failed first
	// start leaves no new identity behind.
	st, err := loadState(statePath)
	newIdentity := errors.Is(err, os.ErrNotExist)
	switch {
	case newIdentity:
		st = persisted{Format: stateFormat, NodeID: newNodeID()}
	case err != nil:
		return nil, err
	}
	// The pinned certificate: from the join token, else from agent.json
	// (a node that joined by approval).
	fp, err := pinFor(cfg, st)
	if err != nil {
		return nil, err
	}
	a := &Agent{
		opts:       opts,
		cfg:        cfg,
		log:        opts.Log,
		fp:         fp,
		table:      NewTable(cfg.Suffix),
		statePath:  statePath,
		cachePath:  filepath.Join(cfg.StateDir, CacheFile),
		statusPath: filepath.Join(cfg.StateDir, StatusFile),
		kick:       make(chan struct{}, 1),
		ready:      make(chan struct{}),
		srvChanged: make(chan struct{}),
		discover:   cfg.Server == "",
		fpText:     token.FormatFingerprint(fp),
		hbInterval: a0(cfg.Heartbeat, defaultHeartbeat),
	}
	a.st = st
	a.status = Status{Version: opts.Version, StateDir: cfg.StateDir, NodeID: st.NodeID, Joined: JoinedToken}
	if cfg.JoinToken == "" {
		a.status.Joined = JoinedApproval
	}
	if a.opts.Locator == nil {
		if a.discover {
			a.opts.Locator = &discovery.Locator{FP: fp, Log: a.log,
				Prober: discovery.Prober{Port: uint16(cfg.DiscoveryPort), Log: a.log}}
		} else {
			a.opts.Locator = StaticLocator(withDefaultPort(cfg.Server))
		}
	}
	if a.discover {
		a.status.Discovery = &DiscoveryStatus{State: DiscIdle, Port: cfg.DiscoveryPort}
	}

	m, dropped, err := loadCache(a.cachePath)
	switch {
	case err == nil:
		a.table.SetMap(m)
		a.status.FromCache = true
		a.log.Info("loaded cached map", "records", len(m.Records), "version", m.Version, "dropped", dropped)
	case !errors.Is(err, os.ErrNotExist):
		a.log.Warn("ignoring unreadable map cache", "err", err)
	}

	// The responder binds after the cache is loaded: names answer offline
	// from the first query, and a bind failure is a startup error.
	listen := cfg.Listen
	if listen == "" {
		listen = DefaultListen()
	}
	if opts.DNS != nil {
		d, err := opts.DNS(listen, a.table)
		if err != nil {
			return nil, err
		}
		a.dns = d
		a.status.DNS = &DNSStatus{Listen: listen}
		if l := d.Status().Listen; l != "" {
			listen = l // the bound address (port 0 in tests)
		}
	}
	if opts.OS != nil {
		ap, err := netip.ParseAddrPort(listen)
		if err != nil {
			a.closeDNS()
			return nil, fmt.Errorf("listen: %w", err)
		}
		env := *opts.OS
		if env.Log == nil {
			env.Log = a.log
		}
		a.sys, err = sysdns.NewManager(env, sysdns.Settings{
			Mode: cfg.Mode, Listen: ap, KeepHostsOnStop: cfg.KeepHostsOnStop, StateDir: cfg.StateDir,
			SearchFirst: cfg.SearchFirst,
		})
		if err != nil {
			a.closeDNS()
			return nil, err
		}
	}
	if newIdentity {
		if err := saveState(a.statePath, st); err != nil {
			a.closeDNS()
			return nil, err
		}
	}
	return a, nil
}

func (a *Agent) closeDNS() {
	if a.dns != nil {
		a.dns.Close()
	}
}

func a0(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Table returns the live name table (for the DNS responder in M3).
func (a *Agent) Table() Source { return a.table }

// Run runs the agent until ctx is cancelled. It returns nil on a clean stop.
func (a *Agent) Run(ctx context.Context) error {
	a.mu.Lock()
	a.status.Running = true
	a.status.PID = os.Getpid()
	a.status.Started = time.Now()
	a.mu.Unlock()
	a.writeStatus()
	defer func() {
		a.mu.Lock()
		a.status.Running = false
		a.status.Connected = false
		a.mu.Unlock()
		a.writeStatus()
		a.log.Info("localdns agent stopped")
	}()
	if a.dns != nil {
		// Deferred after the status write above, so it runs first: the final
		// status.json shows the responder down.
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := a.dns.Serve(ctx); err != nil {
				a.log.Error("DNS responder failed; names no longer answer over DNS", "err", err)
				a.writeStatus()
			}
		}()
		defer func() {
			a.dns.Close()
			<-done
		}()
		a.log.Info("DNS responder listening", "addr", a.dns.Status().Listen, "suffix", a.table.Snapshot().Suffix)
	}
	if a.sys != nil {
		// Applied once the responder serves (so the OS never points at a dead
		// port) and removed before it closes (deferred later, so runs first).
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.osLoop(ctx)
		}()
		defer func() {
			<-done
			sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := a.sys.Stop(sctx); err != nil {
				a.log.Error("removing system DNS changes", "err", err, "hint", "run `localdns agent --cleanup` as root")
			}
		}()
	}

	addr, source, err := a.initialServer(ctx)
	if err != nil {
		return nil // ctx cancelled
	}
	a.mu.Lock()
	a.server = addr
	a.status.Server = addr
	a.status.ServerSource = source
	a.base = client.New(addr, a.fp, a.cfg.JoinToken)
	// Reuse the stored node key unless the requested name changed (then
	// register again so the server renames the node). Without a join token
	// (joined by approval) the agent cannot register again: it keeps its key.
	if a.st.NodeKey != "" && (a.st.RequestedName == a.cfg.Name || a.cfg.JoinToken == "") {
		a.node = a.base.WithToken(a.st.NodeKey)
		close(a.ready)
		if a.st.RequestedName != a.cfg.Name {
			a.log.Warn("name in agent.conf changed, but this node joined by approval and has no join token to register again; ask the admin to rename it (localdns nodes rename)",
				"name", a.st.Name, "requested", a.cfg.Name)
		}
	}
	a.mu.Unlock()
	a.log.Info("localdns agent starting", "server", addr, "found", source, "node_id", a.st.NodeID, "state_dir", a.cfg.StateDir, "version", a.opts.Version)

	a.checkIP(ctx)
	a.writeStatus()

	var wg sync.WaitGroup
	wg.Go(func() { a.mapLoop(ctx) })
	if a.discover {
		wg.Go(func() { a.rediscoverLoop(ctx) })
	}
	a.controlLoop(ctx)
	wg.Wait()
	return nil
}

// osLoop applies the OS integration at start (reconciling leftovers of a
// crashed run), after every name-table change (hosts mode rewrites its
// block; a suffix change moves the resolver config) and every
// OSCheckInterval (re-applies what was removed behind the agent's back).
func (a *Agent) osLoop(ctx context.Context) {
	a.log.Info("OS integration", "mode", a.cfg.Mode, "backend", a.sys.Backend())
	lastErr := ""
	lastHealthy := true
	for {
		snap, changed := a.table.Watch()
		err := a.sys.Apply(ctx, desired(snap))
		if ctx.Err() != nil {
			return
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != lastErr {
			if err != nil {
				a.log.Error("OS integration failed; names may not resolve system-wide", "err", err)
			} else if lastErr != "" {
				a.log.Info("OS integration applied")
			}
		}
		st := a.sys.Status()
		if st.Healthy != lastHealthy && err == nil {
			for _, c := range st.Checks {
				if !c.OK {
					a.log.Warn("OS integration check failed", "check", c.Name, "detail", c.Detail)
				}
			}
		}
		lastErr, lastHealthy = msg, st.Healthy
		a.writeStatus()

		t := time.NewTimer(a.opts.OSCheckInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-changed:
			t.Stop()
			sleepCtx(ctx, 200*time.Millisecond) // batch bursts of changes
		case <-t.C:
		}
	}
}

// desired turns a name-table snapshot into what the OS should point at.
func desired(s *Snapshot) sysdns.Desired {
	d := sysdns.Desired{Suffix: s.Suffix, Hosts: make([]sysdns.Host, 0, len(s.Records))}
	for _, r := range s.Records {
		d.Hosts = append(d.Hosts, sysdns.Host{Name: r.Name, IP: r.IP})
	}
	return d
}

// initialServer picks the server address at start: the configured one;
// in discovery mode the remembered one (saved with the join token's
// fingerprint), else the result of discovery rounds (retried with backoff).
func (a *Agent) initialServer(ctx context.Context) (addr, source string, err error) {
	if !a.discover {
		addr, err = a.locate(ctx, a.newBackoff())
		return addr, SourceConfigured, err
	}
	a.mu.Lock()
	remembered := ""
	if a.st.Server != "" && a.st.ServerFP == a.fpText {
		remembered = a.st.Server
	}
	a.mu.Unlock()
	if remembered != "" {
		// Used without probing: discovery runs again only if it stops
		// answering for a while (rediscoverLoop).
		a.log.Info("using the remembered main node address", "server", remembered)
		a.setDiscovery(func(d *DiscoveryStatus) { d.State = DiscRemembered })
		return remembered, SourceRemembered, nil
	}
	a.log.Info("no server configured; looking for the main node by broadcast", "port", a.cfg.DiscoveryPort)
	addr, err = a.locate(ctx, &backoff{min: a.opts.MinBackoff, max: a.opts.DiscoveryMaxBackoff})
	if err != nil {
		return "", "", err
	}
	a.remember(addr)
	return addr, SourceDiscovered, nil
}

// locate asks the Locator for the server address, retrying with backoff.
func (a *Agent) locate(ctx context.Context, bo *backoff) (string, error) {
	for {
		addr, err := a.locateOnce(ctx)
		if err == nil {
			return addr, nil
		}
		wait := bo.next()
		a.log.Warn("cannot locate the main node", "err", err, "retry_in", wait.Round(time.Second))
		a.setDiscovery(func(d *DiscoveryStatus) { d.NextRound = time.Now().Add(wait) })
		a.writeStatus()
		if !sleepCtx(ctx, wait) {
			return "", ctx.Err()
		}
	}
}

// locateOnce runs the Locator once and records the round in the status.
func (a *Agent) locateOnce(ctx context.Context) (string, error) {
	a.setDiscovery(func(d *DiscoveryStatus) {
		if d.State != DiscRediscovering {
			d.State = DiscSearching
		}
		d.NextRound = time.Time{}
	})
	if a.discover {
		a.writeStatus()
	}
	addr, err := a.opts.Locator.Locate(ctx)
	if err == nil && addr == "" {
		err = errors.New("locator returned no address")
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	now := time.Now()
	a.setDiscovery(func(d *DiscoveryStatus) {
		d.Rounds++
		d.LastRound = now
		if err != nil {
			d.State, d.LastError = DiscFailed, err.Error()
			return
		}
		d.State, d.LastError, d.LastFound, d.Found = DiscFound, "", now, withDefaultPort(addr)
	})
	if err != nil {
		return "", err
	}
	return withDefaultPort(addr), nil
}

// setDiscovery updates the discovery status (no-op outside discovery mode).
func (a *Agent) setDiscovery(f func(*DiscoveryStatus)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.Discovery != nil {
		f(a.status.Discovery)
	}
}

// remember saves a discovered address in agent.json, with the fingerprint
// it was verified against.
func (a *Agent) remember(addr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.Server == addr && a.st.ServerFP == a.fpText {
		return
	}
	a.st.Server, a.st.ServerFP = addr, a.fpText
	a.saveStateLocked()
}

// rediscoverLoop (discovery mode) watches reachability. Once the server has
// been unreachable for RediscoverAfter with at least RediscoverFailures
// failed requests in a row, it runs discovery rounds (backing off up to
// DiscoveryMaxBackoff) until the server answers again or a server with the
// pinned certificate is found at another address; then it switches to it.
func (a *Agent) rediscoverLoop(ctx context.Context) {
	bo := &backoff{min: a.opts.MinBackoff, max: a.opts.DiscoveryMaxBackoff}
	var next time.Time
	for {
		if !sleepCtx(ctx, a.opts.IPCheckInterval) {
			return
		}
		a.mu.Lock()
		since, fails, cur := a.status.UnreachableSince, a.failures, a.server
		a.mu.Unlock()
		if since.IsZero() || time.Since(since) < a.opts.RediscoverAfter || fails < a.opts.RediscoverFailures {
			bo.reset()
			next = time.Time{}
			if since.IsZero() {
				a.setDiscovery(func(d *DiscoveryStatus) {
					if d.State == DiscRediscovering || d.State == DiscFailed {
						d.State, d.NextRound = DiscIdle, time.Time{} // answering again
					}
				})
			}
			continue
		}
		if time.Now().Before(next) {
			continue
		}
		a.log.Warn("main node unreachable; looking for it by broadcast", "server", cur,
			"unreachable_for", time.Since(since).Round(time.Second), "failed_requests", fails)
		a.setDiscovery(func(d *DiscoveryStatus) { d.State = DiscRediscovering })
		addr, err := a.locateOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		wait := bo.next()
		if err != nil {
			a.log.Warn("rediscovery failed", "err", err, "retry_in", wait.Round(time.Second))
			a.setDiscovery(func(d *DiscoveryStatus) { d.State, d.NextRound = DiscRediscovering, time.Now().Add(wait) })
			next = time.Now().Add(wait)
			a.writeStatus()
			continue
		}
		if addr == cur {
			// Verified over TLS just now, so it answers again; the next request
			// clears the unreachable state.
			a.log.Info("rediscovery found the same address; it answers again", "server", addr)
			next = time.Now().Add(wait)
			a.kickControl()
			a.writeStatus()
			continue
		}
		a.switchServer(addr)
		bo.reset()
		next = time.Time{}
	}
}

// switchServer moves to a newly discovered address (same certificate, so
// the same main node: the node key stays valid).
func (a *Agent) switchServer(addr string) {
	a.mu.Lock()
	old := a.server
	a.server = addr
	a.status.Server = addr
	a.status.ServerSource = SourceDiscovered
	a.base = client.New(addr, a.fp, a.cfg.JoinToken)
	if a.node != nil {
		a.node = a.base.WithToken(a.st.NodeKey)
	}
	a.failures = 0
	close(a.srvChanged) // aborts the pending long-poll to the old address
	a.srvChanged = make(chan struct{})
	a.mu.Unlock()
	a.remember(addr)
	a.log.Info("switched to the rediscovered main node", "old", old, "new", addr)
	a.kickControl()
	a.writeStatus()
}

func (a *Agent) kickControl() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// controlLoop registers, heartbeats and watches the local IP.
func (a *Agent) controlLoop(ctx context.Context) {
	bo := a.newBackoff()
	var retryAt, hbDue time.Time
	for {
		now := time.Now()
		a.checkIP(ctx)
		node := a.nodeClient()
		if !now.Before(retryAt) {
			switch {
			case node == nil:
				if err := a.register(ctx); err != nil {
					retryAt = now.Add(bo.next())
				} else {
					bo.reset()
					retryAt, hbDue = time.Time{}, now.Add(a.heartbeatInterval())
				}
			case a.ipUnreported() || !now.Before(hbDue):
				err := a.heartbeat(ctx, node)
				switch {
				case isUnknownNode(err):
					a.dropNode(node)
					retryAt = time.Time{}
				case err != nil:
					retryAt = now.Add(bo.next())
				default:
					bo.reset()
					retryAt, hbDue = time.Time{}, now.Add(a.heartbeatInterval())
				}
			}
		}
		a.maybeWriteStatus()

		wait := a.opts.IPCheckInterval
		for _, t := range []time.Time{retryAt, hbDue} {
			if d := time.Until(t); d > 0 && d < wait {
				wait = d
			}
		}
		if a.nodeClient() == nil && !retryAt.After(time.Now()) {
			wait = 0 // register right away
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-a.kick:
			timer.Stop()
		}
	}
}

// mapLoop long-polls the map and applies every new version.
func (a *Agent) mapLoop(ctx context.Context) {
	bo := a.newBackoff()
	for {
		node := a.waitNode(ctx)
		if node == nil {
			return
		}
		a.mu.Lock()
		changed := a.srvChanged
		a.mu.Unlock()
		epoch, ver := a.table.ServerVersion()
		cctx, cancel := context.WithTimeout(ctx, a.opts.MapWait+20*time.Second)
		reqDone := make(chan struct{})
		go func() {
			select {
			case <-changed:
				cancel()
			case <-reqDone:
			}
		}()
		m, err := node.Map(cctx, epoch, ver, a.opts.MapWait)
		close(reqDone)
		cancel()
		if ctx.Err() != nil {
			return
		}
		select {
		case <-changed:
			continue // server switched mid-request: ask the new one
		default:
		}
		if err != nil {
			if isUnknownNode(err) {
				a.dropNode(node)
			}
			a.fail("sync", err)
			if !sleepCtx(ctx, bo.next()) {
				return
			}
			continue
		}
		bo.reset()
		a.ok()
		if m != nil {
			a.applyMap(m)
		} else {
			a.confirmMap()
		}
	}
}

// confirmMap records a 304: the server confirmed that the map held (maybe
// loaded from the cache) is current, so it counts as a sync.
func (a *Agent) confirmMap() {
	a.mu.Lock()
	first := a.status.FromCache || a.status.LastSync.IsZero()
	a.status.LastSync = time.Now()
	a.status.FromCache = false
	a.mu.Unlock()
	if first {
		a.writeStatus()
	}
}

func (a *Agent) nodeClient() *client.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.node
}

// waitNode blocks until the agent holds a node key (or ctx ends: nil).
func (a *Agent) waitNode(ctx context.Context) *client.Client {
	for {
		a.mu.Lock()
		n, ready := a.node, a.ready
		a.mu.Unlock()
		if n != nil {
			return n
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ready:
		}
	}
}

// dropNode forgets a node key the server no longer knows (401 unknown_node)
// so the control loop registers again.
func (a *Agent) dropNode(c *client.Client) {
	a.mu.Lock()
	if a.node == c && c != nil {
		a.log.Warn("server does not know this node any more; registering again")
		a.node = nil
		a.ready = make(chan struct{})
		a.st.NodeKey = ""
		a.saveStateLocked()
	}
	a.mu.Unlock()
	a.kickControl()
}

func isUnknownNode(err error) bool {
	var e *client.Error
	return errors.As(err, &e) && e.Status == 401 && e.Code == api.CodeUnknownNode
}

func (a *Agent) ipUnreported() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ip.IsValid() && a.ip != a.reported
}

func (a *Agent) heartbeatInterval() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hbInterval
}

// checkIP polls the IP source and records a change (the control loop then
// heartbeats at once). It reports whether the IP changed.
func (a *Agent) checkIP(ctx context.Context) bool {
	a.mu.Lock()
	server := a.server
	a.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	ip, err := a.opts.IPSource(cctx, server)
	cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.ipWarn = "cannot determine the local IP facing the server: " + err.Error()
		return false
	}
	ip = ip.Unmap()
	a.ipWarn = ""
	if ip.IsLoopback() {
		a.ipWarn = fmt.Sprintf("local IP %s is a loopback address and no LAN address was found; the server rejects it — set ip in agent.conf", ip)
	}
	if ip == a.ip {
		return false
	}
	if a.ip.IsValid() {
		a.log.Info("local IP changed", "old", a.ip, "new", ip)
	} else {
		a.log.Info("local IP", "ip", ip)
	}
	a.ip = ip
	a.updateSelfLocked()
	return true
}

// selfIPLocked is the address of the agent's own record: the locally
// detected one, or for an agent linked to the main node's own record the
// address the server registered (self_ip). Caller holds a.mu.
func (a *Agent) selfIPLocked() netip.Addr {
	if a.st.MainNode {
		if ip, err := netip.ParseAddr(a.st.MainIP); err == nil {
			return ip
		}
	}
	return a.ip
}

// updateSelfLocked refreshes the own record and the status IP. Caller holds a.mu.
func (a *Agent) updateSelfLocked() {
	ip := a.selfIPLocked()
	if ip.IsValid() {
		a.status.IP = ip.String()
	}
	a.table.SetSelf(a.st.NodeID, a.st.Name, ip)
}

// setMainNodeLocked records whether the server linked this agent to the
// main node's own record (it runs on the main node's machine), and the
// address the server keeps for it. Caller holds a.mu.
func (a *Agent) setMainNodeLocked(main bool, ip netip.Addr) {
	mainIP := ""
	if main && ip.IsValid() {
		mainIP = ip.String()
	}
	if a.st.MainNode == main && a.st.MainIP == mainIP {
		return
	}
	if main && !a.st.MainNode {
		a.log.Info("linked to the main node's own record (this agent runs on the main node; its name and IP come from server.conf)", "ip", mainIP)
	}
	a.st.MainNode, a.st.MainIP = main, mainIP
	a.saveStateLocked()
	a.updateSelfLocked()
}

func (a *Agent) hostname() string {
	h, err := a.opts.Hostname()
	if err != nil {
		return ""
	}
	return h
}

// errRejoin is the status of a node without join token whose key the
// main node no longer knows.
var errRejoin = errors.New("the main node no longer knows this node (removed by an admin?) and there is no join token to register again; join again: sudo localdns install")

// register sends POST /v1/register with the join token.
func (a *Agent) register(ctx context.Context) error {
	if a.cfg.JoinToken == "" {
		// Joined by approval: nothing to register with. Not a network
		// failure (no rediscovery); the cached map keeps answering.
		a.mu.Lock()
		changed := a.status.LastError != errRejoin.Error()
		a.status.LastError = errRejoin.Error()
		a.mu.Unlock()
		if changed {
			a.log.Error(errRejoin.Error())
			a.writeStatus()
		}
		return errRejoin
	}
	a.mu.Lock()
	ip, id, base, server := a.ip, a.st.NodeID, a.base, a.server
	a.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, a.opts.RequestTimeout)
	defer cancel()
	res, err := base.Register(cctx, api.RegisterRequest{
		NodeID: id, Hostname: a.hostname(), RequestedName: a.cfg.Name, IP: ip,
		OS: runtime.GOOS, Version: a.opts.Version,
	})
	if err != nil {
		a.fail("register", err)
		return err
	}
	a.mu.Lock()
	a.st.NodeKey, a.st.Server, a.st.ServerFP, a.st.RequestedName = res.NodeKey, server, a.fpText, a.cfg.Name
	a.st.Name, a.st.Preferred = res.Name, res.Preferred
	a.saveStateLocked()
	a.nameWarn = res.Warning
	a.hbInterval = effectiveHeartbeat(a.cfg.Heartbeat, res.HeartbeatS)
	if a.node == nil {
		close(a.ready)
	}
	a.node = base.WithToken(res.NodeKey)
	a.reported = ip
	a.setMainNodeLocked(res.MainNode, res.IP)
	a.updateSelfLocked()
	a.mu.Unlock()
	if res.IP.IsValid() {
		ip = res.IP // the server's view (for the main node's own record: self_ip)
	}
	a.log.Info("registered", "name", res.FQDN, "ip", ip, "main_node", res.MainNode, "warning", res.Warning)
	if res.Warning != "" {
		a.log.Warn(res.Warning)
	}
	a.ok()
	return nil
}

// effectiveHeartbeat is the configured interval, but never longer than the
// server's (it marks nodes offline after 3× its own interval).
func effectiveHeartbeat(cfg time.Duration, serverS int) time.Duration {
	srv := time.Duration(serverS) * time.Second
	if srv <= 0 {
		srv = defaultHeartbeat
	}
	if cfg > 0 && cfg < srv {
		return cfg
	}
	return srv
}

// heartbeat sends POST /v1/heartbeat with the current IP and hostname.
func (a *Agent) heartbeat(ctx context.Context, node *client.Client) error {
	a.mu.Lock()
	ip := a.ip
	a.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, a.opts.RequestTimeout)
	defer cancel()
	res, err := node.Heartbeat(cctx, api.HeartbeatRequest{IP: ip, Hostname: a.hostname()})
	if err != nil {
		a.fail("heartbeat", err)
		return err
	}
	a.mu.Lock()
	a.reported = ip
	a.nameWarn = res.Warning
	a.setNameLocked(res.Name)
	a.setMainNodeLocked(res.MainNode, res.IP)
	if res.Warning == "" && a.st.Preferred != a.st.Name {
		// No warning means name == preferred (an admin rename sets both).
		a.st.Preferred = a.st.Name
		a.saveStateLocked()
	}
	a.mu.Unlock()
	a.ok()
	return nil
}

// setNameLocked records the name the server assigned (it may have been
// renamed by the admin). Caller holds a.mu.
func (a *Agent) setNameLocked(name string) {
	if name == "" || name == a.st.Name {
		return
	}
	a.log.Info("node name changed by the server", "old", a.st.Name, "new", name)
	a.st.Name = name
	a.saveStateLocked()
	a.updateSelfLocked()
}

func (a *Agent) saveStateLocked() {
	if err := saveState(a.statePath, a.st); err != nil {
		a.log.Error("saving agent state", "err", err)
	}
}

// applyMap installs a new map from the server and writes the cache.
func (a *Agent) applyMap(m *api.Map) {
	clean, dropped := sanitizeMap(m)
	if clean == nil {
		a.log.Error("ignoring map with invalid suffix", "suffix", m.Suffix)
		return
	}
	if dropped > 0 {
		a.log.Warn("dropped invalid records from the map", "count", dropped)
	}
	a.mu.Lock()
	if clean.Suffix != a.cfg.Suffix {
		w := fmt.Sprintf("server suffix %q differs from configured suffix %q; using the server's", clean.Suffix, a.cfg.Suffix)
		if a.suffixWarn != w {
			a.log.Warn(w)
		}
		a.suffixWarn = w
	} else {
		a.suffixWarn = ""
	}
	for _, r := range clean.Records {
		if r.Node == a.st.NodeID {
			a.setNameLocked(r.Name)
		}
	}
	a.status.LastSync = time.Now()
	a.status.FromCache = false
	a.mu.Unlock()
	a.table.SetMap(clean)
	a.log.Debug("map updated", "version", clean.Version, "records", len(clean.Records))
	if err := saveCache(a.cachePath, clean); err != nil {
		a.log.Error("writing map cache", "err", err)
	}
	a.writeStatus()
}

// ok records a successful request.
func (a *Agent) ok() {
	a.mu.Lock()
	was := a.status.Connected
	a.status.Connected = true
	a.status.LastContact = time.Now()
	a.status.UnreachableSince = time.Time{}
	a.status.LastError = ""
	a.failures = 0
	a.mu.Unlock()
	if !was {
		a.log.Info("connected to the main node")
		a.writeStatus()
	}
}

// fail records a failed request. An API error means the server is
// reachable but refused; anything else means it is unreachable.
func (a *Agent) fail(op string, err error) {
	var apiErr *client.Error
	reachable := errors.As(err, &apiErr)
	msg := op + ": " + err.Error()
	a.mu.Lock()
	changed := a.status.LastError != msg || a.status.Connected != reachable
	if reachable {
		a.status.LastContact = time.Now()
		a.status.UnreachableSince = time.Time{}
		a.failures = 0
	} else {
		a.failures++
		if a.status.UnreachableSince.IsZero() {
			a.status.UnreachableSince = time.Now()
		}
	}
	a.status.Connected = reachable
	a.status.LastError = msg
	a.mu.Unlock()
	if changed {
		a.log.Warn("main node request failed", "op", op, "err", err)
		a.writeStatus()
	} else {
		a.log.Debug("main node request failed", "op", op, "err", err)
	}
}

// Status returns the current status.
func (a *Agent) Status() Status {
	snap := a.table.Snapshot()
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status
	if st.Discovery != nil {
		d := *st.Discovery
		st.Discovery = &d
	}
	st.Updated = time.Now()
	st.StatusIntervalS = int(a.statusInterval() / time.Second)
	st.Registered = a.node != nil
	st.Name, st.Preferred = a.st.Name, a.st.Preferred
	if st.Name != "" {
		st.FQDN = st.Name + "." + snap.Suffix
	}
	st.Suffix = snap.Suffix
	st.MapEpoch, st.MapVersion, st.Records = snap.Epoch, snap.Version, len(snap.Records)
	if a.dns != nil {
		d := a.dns.Status()
		st.DNS = &d
	}
	if a.sys != nil {
		o := a.sys.Status()
		st.OS = &o
	}
	st.MainNode = a.st.MainNode
	ipWarn := a.ipWarn
	if a.st.MainNode && a.st.MainIP != "" {
		ipWarn = "" // the server keeps the main node's own IP; the detected one is not used
	}
	st.Warnings = nil
	for _, w := range []string{a.nameWarn, ipWarn, a.suffixWarn} {
		if w != "" {
			st.Warnings = append(st.Warnings, w)
		}
	}
	return st
}

// statusInterval: status.json is rewritten at least this often. Caller holds a.mu.
func (a *Agent) statusInterval() time.Duration {
	return max(min(a.hbInterval, defaultHeartbeat), time.Second)
}

func (a *Agent) writeStatus() {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	st := a.Status()
	if err := writeJSONFile(a.statusPath, st); err != nil {
		a.log.Error("writing status file", "err", err)
	}
	a.mu.Lock()
	a.lastWrite = time.Now()
	if st.DNS != nil {
		a.lastDNSQ = st.DNS.Queries
	}
	a.mu.Unlock()
}

// maybeWriteStatus rewrites status.json when the interval is over, or when
// the DNS counters moved (then at most once per IP check, ≈ 5 s).
func (a *Agent) maybeWriteStatus() {
	a.mu.Lock()
	due := time.Since(a.lastWrite) >= a.statusInterval()
	a.mu.Unlock()
	if !due && a.dns != nil {
		q := a.dns.Status().Queries
		a.mu.Lock()
		due = q != a.lastDNSQ && time.Since(a.lastWrite) >= min(a.opts.IPCheckInterval, a.statusInterval())
		a.mu.Unlock()
	}
	if due {
		a.writeStatus()
	}
}

// backoff is exponential backoff with jitter (DESIGN.md §6: 1 s → 30 s).
type backoff struct {
	min, max, cur time.Duration
}

func (a *Agent) newBackoff() *backoff {
	return &backoff{min: a.opts.MinBackoff, max: a.opts.MaxBackoff}
}

func (b *backoff) next() time.Duration {
	if b.cur == 0 {
		b.cur = b.min
	} else {
		b.cur = min(b.cur*2, b.max)
	}
	half := b.cur / 2
	return half + rand.N(half+1) // [cur/2, cur]
}

func (b *backoff) reset() { b.cur = 0 }

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
