package sysdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tiepduong7c9/localdns/internal/fsutil"
)

// AppliedFile records the system changes the agent has made (0644; no secrets).
const AppliedFile = "applied.json"

const appliedFormat = 1

// retryEvery limits how often a failed check re-runs a hook.
const retryEvery = 10 * time.Minute

// Change kinds.
const (
	KindDir    = "dir"    // a directory localdns created (removed again only if empty)
	KindFile   = "file"   // a file localdns owns (removed only if it still starts with Marker)
	KindHosts  = "hosts"  // the managed block in a hosts file
	KindScutil = "scutil" // a macOS dynamic-store key
)

// Hooks run once after a batch of changes.
const (
	HookFlushMDNS      = "flush-mdns"      // dscacheutil -flushcache; killall -HUP mDNSResponder
	HookReloadResolved = "reload-resolved" // systemctl [--no-block] reload-or-restart systemd-resolved
)

// Change is one recorded system change.
type Change struct {
	Kind string `json:"kind"`
	Path string `json:"path,omitempty"` // logical path (without Env.Root)
	Key  string `json:"key,omitempty"`  // scutil key
	Hook string `json:"hook,omitempty"` // run after applying or undoing it

	content string              // KindFile: wanted content; KindScutil: set script
	lines   []string            // KindHosts: block body
	want    map[string][]string // KindScutil: wanted dictionary
}

func (c Change) id() string { return c.Kind + ":" + c.Path + c.Key }

// String describes the change for people.
func (c Change) String() string {
	switch c.Kind {
	case KindDir:
		return "directory " + c.Path
	case KindFile:
		return "file " + c.Path
	case KindHosts:
		return "localdns block in " + c.Path
	case KindScutil:
		return "dynamic store key " + c.Key
	}
	return c.id()
}

// Applied is applied.json.
type Applied struct {
	Format  int       `json:"format"`
	Backend string    `json:"backend,omitempty"`
	Updated time.Time `json:"updated"`
	Changes []Change  `json:"changes"`
}

// ReadApplied reads applied.json from a state dir. A missing file is an
// empty record.
func ReadApplied(stateDir string) (Applied, error) {
	a := Applied{Format: appliedFormat}
	data, err := os.ReadFile(filepath.Join(stateDir, AppliedFile))
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return a, fmt.Errorf("%s: %w", AppliedFile, err)
	}
	if a.Format != appliedFormat {
		return a, fmt.Errorf("%s: unknown format %d", AppliedFile, a.Format)
	}
	return a, nil
}

// Check is one health check of the integration.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Warn   bool   `json:"warn,omitempty"` // OK, but worth knowing; does not affect health
	Detail string `json:"detail,omitempty"`

	hook string // a hook that may fix it
}

// Status is the integration's part of status.json.
type Status struct {
	Mode    string    `json:"mode"`              // configured mode
	Backend string    `json:"backend"`           // what it means on this machine
	Applied bool      `json:"applied"`           // the last apply succeeded
	Healthy bool      `json:"healthy"`           // every check passed
	Checks  []Check   `json:"checks,omitempty"`  // last checks
	Error   string    `json:"error,omitempty"`   // last apply error
	Checked time.Time `json:"checked,omitzero"`  // time of the last apply/check
	Changes []string  `json:"changes,omitempty"` // recorded changes (applied.json)
}

// Manager applies and removes the OS integration and keeps applied.json.
// Apply and Stop must not run concurrently; Status may be called any time.
type Manager struct {
	env     Env
	set     Settings
	backend string
	path    string

	opMu      sync.Mutex // serialises Apply/Stop/Cleanup
	applied   Applied
	lastRetry map[string]time.Time // hook → last time a failed check ran it

	stMu   sync.Mutex
	status Status
}

// NewManager selects the backend and loads applied.json (changes left by an
// earlier run are reconciled by the first Apply).
func NewManager(env Env, set Settings) (*Manager, error) {
	env = env.withDefaults()
	if set.StateDir == "" {
		return nil, errors.New("sysdns: empty state dir")
	}
	b, err := SelectBackend(env, set.Mode)
	if err != nil {
		return nil, err
	}
	if b != BackendOff && b != BackendHosts && !set.Listen.Addr().IsLoopback() {
		return nil, fmt.Errorf("sysdns: responder address %s is not loopback", set.Listen)
	}
	m := &Manager{env: env, set: set, backend: b, path: filepath.Join(set.StateDir, AppliedFile)}
	a, err := ReadApplied(set.StateDir)
	if err != nil {
		return nil, fmt.Errorf("%w (it records the system DNS changes of an earlier run; fix or delete it after undoing them by hand)", err)
	}
	m.applied = a
	m.status = Status{Mode: set.Mode, Backend: b, Changes: describe(a.Changes)}
	return m, nil
}

// Backend returns the selected backend.
func (m *Manager) Backend() string { return m.backend }

// Status returns the last status.
func (m *Manager) Status() Status {
	m.stMu.Lock()
	defer m.stMu.Unlock()
	st := m.status
	st.Checks = slices.Clone(st.Checks)
	st.Changes = slices.Clone(st.Changes)
	return st
}

func (m *Manager) setStatus(f func(*Status)) {
	m.stMu.Lock()
	defer m.stMu.Unlock()
	f(&m.status)
	m.status.Changes = describe(m.applied.Changes)
	m.status.Checked = time.Now()
}

func describe(cs []Change) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.String())
	}
	return out
}

// plan lists the changes the backend wants for d, in apply order.
func (m *Manager) plan(d Desired) []Change {
	l := m.set.Listen
	switch m.backend {
	case BackendMacOS:
		return []Change{
			{Kind: KindDir, Path: ResolverDir},
			{Kind: KindFile, Path: ResolverDir + "/" + d.Suffix, Hook: HookFlushMDNS, content: ResolverFile(l)},
			{Kind: KindScutil, Key: ScutilKey, Hook: HookFlushMDNS, content: ScutilScript(l, d.Suffix, m.order()), want: scutilWant(l, d.Suffix, m.order())},
		}
	case BackendResolved:
		return []Change{
			{Kind: KindDir, Path: ResolvedDropInDir},
			{Kind: KindFile, Path: ResolvedDropIn, Hook: HookReloadResolved, content: ResolvedDropInFile(l, d.Suffix)},
		}
	case BackendHosts:
		lines := HostsLines(d.Suffix, d.Hosts)
		if lines == nil {
			lines = []string{}
		}
		return []Change{{Kind: KindHosts, Path: HostsPath, Hook: m.hostsHook(), lines: lines}}
	}
	return nil
}

func (m *Manager) hostsHook() string {
	if m.env.GOOS == "darwin" {
		return HookFlushMDNS
	}
	return ""
}

// Apply makes the system match d: it undoes recorded changes that are no
// longer wanted (another suffix or mode, or leftovers of a crashed run),
// applies the wanted ones (idempotent: unchanged files are not rewritten),
// runs the hooks of what changed and checks the result. It is cheap enough
// to call on every map change and periodically (it re-applies whatever was
// removed behind the agent's back).
func (m *Manager) Apply(ctx context.Context, d Desired) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	plan := m.plan(d)
	want := map[string]bool{}
	for _, c := range plan {
		want[c.id()] = true
	}
	var errs []error
	hooks := map[string]bool{}

	// 1. Undo what is recorded but no longer wanted, newest first.
	for i := len(m.applied.Changes) - 1; i >= 0; i-- {
		c := m.applied.Changes[i]
		if want[c.id()] {
			continue
		}
		if err := m.undo(ctx, c); err != nil {
			errs = append(errs, err)
			continue
		}
		m.env.Log.Info("removed system DNS change", "change", c.String())
		hooks[c.Hook] = true
		m.applied.Changes = slices.Delete(m.applied.Changes, i, i+1)
		if err := m.save(); err != nil {
			errs = append(errs, err)
		}
	}

	// 2. Apply what is wanted. Record first, then change (write-ahead).
	for _, c := range plan {
		if err := m.precheck(c); err != nil {
			errs = append(errs, err)
			continue
		}
		if c.Kind == KindDir {
			if _, err := os.Stat(m.env.path(c.Path)); err == nil {
				continue // exists: ours if recorded, else not ours to remove
			}
		}
		if !m.recorded(c) {
			m.applied.Changes = append(m.applied.Changes, Change{Kind: c.Kind, Path: c.Path, Key: c.Key, Hook: c.Hook})
			if err := m.save(); err != nil {
				m.applied.Changes = m.applied.Changes[:len(m.applied.Changes)-1]
				errs = append(errs, fmt.Errorf("recording %s in %s: %w", c, AppliedFile, err))
				continue // never change what we could not record
			}
		}
		changed, err := m.do(ctx, c)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if changed {
			m.env.Log.Info("applied system DNS change", "change", c.String())
			hooks[c.Hook] = true
		}
	}
	errs = append(errs, m.runHooks(ctx, hooks, true)...)

	// 3. Check; a failed check a hook can fix (resolved not reloaded after a
	// crash, say) gets that hook, at most once per retryEvery so a check
	// that keeps failing does not restart services in a loop.
	checks := m.verify(ctx, d)
	if changedAny(hooks) && !allOK(checks) {
		// configd / resolved pick up changes asynchronously; look again shortly.
		t := time.NewTimer(settleDelay)
		select {
		case <-ctx.Done():
		case <-t.C:
		}
		t.Stop()
		checks = m.verify(ctx, d)
	}
	retry := map[string]bool{}
	for _, c := range checks {
		if !c.OK && c.hook != "" && !hooks[c.hook] && time.Since(m.lastRetry[c.hook]) >= retryEvery {
			retry[c.hook] = true
			if m.lastRetry == nil {
				m.lastRetry = map[string]time.Time{}
			}
			m.lastRetry[c.hook] = time.Now()
		}
	}
	if len(retry) > 0 {
		errs = append(errs, m.runHooks(ctx, retry, true)...)
		checks = m.verify(ctx, d)
	}
	err := errors.Join(errs...)
	m.setStatus(func(s *Status) {
		s.Applied = err == nil
		s.Error = ""
		if err != nil {
			s.Error = err.Error()
		}
		s.Checks = checks
		s.Healthy = err == nil
		for _, c := range checks {
			s.Healthy = s.Healthy && c.OK
		}
	})
	return err
}

// Stop undoes the recorded changes on a clean stop. The hosts block stays
// if KeepHostsOnStop is set (it is still recorded, so uninstall removes it).
func (m *Manager) Stop(ctx context.Context) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	err := m.undoAll(ctx, m.set.KeepHostsOnStop)
	m.setStatus(func(s *Status) {
		s.Applied, s.Healthy, s.Checks = false, false, nil
		s.Error = ""
		if err != nil {
			s.Error = err.Error()
		}
	})
	return err
}

// Cleanup undoes every change recorded in stateDir/applied.json (agent
// --cleanup, uninstall) and returns what it removed.
func Cleanup(ctx context.Context, env Env, stateDir string) ([]string, error) {
	env = env.withDefaults()
	a, err := ReadApplied(stateDir)
	if err != nil {
		return nil, err
	}
	m := &Manager{env: env, path: filepath.Join(stateDir, AppliedFile), applied: a}
	before := describe(a.Changes)
	err = m.undoAll(ctx, false)
	left := map[string]bool{}
	for _, s := range describe(m.applied.Changes) {
		left[s] = true
	}
	var done []string
	for _, s := range before {
		if !left[s] {
			done = append(done, s)
		}
	}
	return done, err
}

func (m *Manager) undoAll(ctx context.Context, keepHosts bool) error {
	var errs []error
	hooks := map[string]bool{}
	for i := len(m.applied.Changes) - 1; i >= 0; i-- {
		c := m.applied.Changes[i]
		if keepHosts && c.Kind == KindHosts {
			continue
		}
		if err := m.undo(ctx, c); err != nil {
			errs = append(errs, err)
			continue
		}
		m.env.Log.Info("removed system DNS change", "change", c.String())
		hooks[c.Hook] = true
		m.applied.Changes = slices.Delete(m.applied.Changes, i, i+1)
		if err := m.save(); err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, m.runHooks(ctx, hooks, false)...)
	return errors.Join(errs...)
}

func (m *Manager) recorded(c Change) bool {
	return slices.ContainsFunc(m.applied.Changes, func(x Change) bool { return x.id() == c.id() })
}

// save writes applied.json, or deletes it when nothing is recorded.
func (m *Manager) save() error {
	if len(m.applied.Changes) == 0 {
		if err := os.Remove(m.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	m.applied.Format = appliedFormat
	m.applied.Backend = m.backend
	m.applied.Updated = time.Now()
	data, err := json.MarshalIndent(m.applied, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o755); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(m.path, append(data, '\n'), 0o644)
}

// precheck refuses to take over a file localdns did not write.
func (m *Manager) precheck(c Change) error {
	if c.Kind != KindFile {
		return nil
	}
	old, err := os.ReadFile(m.env.path(c.Path))
	if err == nil && !managed(old) {
		return fmt.Errorf("%s exists and was not written by localdns; leaving it alone (move it away to let localdns manage it)", c.Path)
	}
	return nil
}

func managed(data []byte) bool { return bytes.HasPrefix(data, []byte(Marker)) }

// do applies one change and reports whether the system changed.
func (m *Manager) do(ctx context.Context, c Change) (bool, error) {
	switch c.Kind {
	case KindDir:
		if err := os.MkdirAll(m.env.path(c.Path), 0o755); err != nil {
			return false, err
		}
		return true, nil
	case KindFile:
		p := m.env.path(c.Path)
		if old, err := os.ReadFile(p); err == nil && string(old) == c.content {
			return false, nil
		}
		if err := writeFileLike(p, []byte(c.content), 0o644); err != nil {
			return false, err
		}
		return true, nil
	case KindHosts:
		return editHosts(m.env.Root, c.Path, c.lines)
	case KindScutil:
		if out, err := m.env.Run.Run(ctx, "show "+c.Key+"\n", "scutil"); err == nil {
			if got, ok := parseScutilDict(out); ok && dictHas(got, c.want) {
				return false, nil
			}
		}
		if _, err := m.env.Run.Run(ctx, c.content, "scutil"); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, fmt.Errorf("unknown change kind %q", c.Kind)
}

// undo reverts one recorded change. Already-reverted changes are fine.
func (m *Manager) undo(ctx context.Context, c Change) error {
	switch c.Kind {
	case KindDir:
		os.Remove(m.env.path(c.Path)) // only succeeds if empty
		return nil
	case KindFile:
		p := m.env.path(c.Path)
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !managed(data) {
			m.env.Log.Warn("not removing a file that localdns no longer owns", "path", c.Path)
			return nil
		}
		return os.Remove(p)
	case KindHosts:
		_, err := editHosts(m.env.Root, c.Path, nil)
		return err
	case KindScutil:
		out, err := m.env.Run.Run(ctx, "show "+c.Key+"\n", "scutil")
		if err == nil && strings.Contains(out, "No such key") {
			return nil
		}
		_, err = m.env.Run.Run(ctx, "remove "+c.Key+"\nquit\n", "scutil")
		return err
	}
	return fmt.Errorf("unknown change kind %q in %s", c.Kind, AppliedFile)
}

// runHooks runs the hooks of changed entries. wait = false (removing
// changes: agent stop, cleanup) queues the resolved reload without waiting
// for it: the agent unit is ordered After=systemd-resolved, so while the
// agent's own stop job runs, systemd holds a resolved restart until the
// agent has exited, and a blocking systemctl would deadlock until its
// timeout. The drop-in is already gone, so the reload can finish later.
func (m *Manager) runHooks(ctx context.Context, hooks map[string]bool, wait bool) []error {
	var errs []error
	if hooks[HookReloadResolved] {
		args := []string{"reload-or-restart", "systemd-resolved"}
		if !wait {
			args = append([]string{"--no-block"}, args...)
		}
		if _, err := m.env.Run.Run(ctx, "", "systemctl", args...); err != nil {
			errs = append(errs, err)
		}
	}
	if hooks[HookFlushMDNS] {
		// Best effort: a failed flush only delays the change until the cache expires.
		if _, err := m.env.Run.Run(ctx, "", "dscacheutil", "-flushcache"); err != nil {
			m.env.Log.Warn("flushing the DNS cache failed", "err", err)
		}
		if _, err := m.env.Run.Run(ctx, "", "killall", "-HUP", "mDNSResponder"); err != nil {
			m.env.Log.Warn("signalling mDNSResponder failed", "err", err)
		}
	}
	return errs
}

var (
	reSearch = func(s string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^\s*search domain\[\d+\]\s*:\s*` + regexp.QuoteMeta(s) + `\s*$`)
	}
	reDomain = func(s string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^\s*domain\s*:\s*` + regexp.QuoteMeta(s) + `\s*$`)
	}
)

// verify checks that the system actually uses the integration.
func (m *Manager) verify(ctx context.Context, d Desired) []Check {
	var checks []Check
	fileCheck := func(name, path, content string) {
		data, err := os.ReadFile(m.env.path(path))
		switch {
		case err != nil:
			checks = append(checks, Check{Name: name, Detail: path + " missing"})
		case string(data) != content:
			checks = append(checks, Check{Name: name, Detail: path + " has unexpected content"})
		default:
			checks = append(checks, Check{Name: name, OK: true, Detail: path})
		}
	}
	l := m.set.Listen
	switch m.backend {
	case BackendMacOS:
		fileCheck("resolver file", ResolverDir+"/"+d.Suffix, ResolverFile(l))
		c := Check{Name: "dynamic store", Detail: ScutilKey + " missing"}
		if out, err := m.env.Run.Run(ctx, "show "+ScutilKey+"\n", "scutil"); err == nil {
			if got, ok := parseScutilDict(out); ok && dictHas(got, scutilWant(l, d.Suffix, m.order())) {
				c = Check{Name: c.Name, OK: true, Detail: ScutilKey}
			} else if ok {
				c.Detail = ScutilKey + " has unexpected values"
			}
		} else {
			c.Detail = err.Error()
		}
		checks = append(checks, c)
		out, err := m.env.Run.Run(ctx, "", "scutil", "--dns")
		route := Check{Name: "routing", Detail: fmt.Sprintf("no resolver for %s in `scutil --dns`", d.Suffix)}
		search := Check{Name: "search domain", Detail: fmt.Sprintf("%s is not in the search list of `scutil --dns`; bare names will not resolve", d.Suffix)}
		if err != nil {
			route.Detail, search.Detail = err.Error(), err.Error()
		} else {
			if reDomain(d.Suffix).MatchString(out) {
				route = Check{Name: route.Name, OK: true, Detail: fmt.Sprintf("*.%s → %s", d.Suffix, l)}
			}
			list := searchList(out)
			if i := slices.Index(list, d.Suffix); i >= 0 {
				search = Check{Name: search.Name, OK: true, Detail: fmt.Sprintf("%s (position %d of %d: %s)", d.Suffix, i+1, len(list), strings.Join(list, ", "))}
			} else if reSearch(d.Suffix).MatchString(out) {
				search = Check{Name: search.Name, OK: true, Detail: d.Suffix}
			}
		}
		checks = append(checks, route, search)
		if m.set.SearchFirst && search.OK {
			// Informational only: the primary resolver's domains (e.g. a VPN
			// such as Tailscale when it is the primary service) always come
			// first and localdns does not try to become the primary resolver.
			c := Check{Name: "search order", OK: true, Detail: d.Suffix + " is searched first, so bare names resolve here before other search domains"}
			if list := searchList(out); len(list) > 0 && list[0] != d.Suffix {
				i := slices.Index(list, d.Suffix)
				c.Warn = true
				c.Detail = fmt.Sprintf("%s searched before %s (primary resolver's domains, e.g. a VPN such as Tailscale); bare names that also exist there resolve to it — use name.%s",
					strings.Join(list[:i], ", "), d.Suffix, d.Suffix)
			}
			checks = append(checks, c)
		}
	case BackendResolved:
		fileCheck("drop-in", ResolvedDropIn, ResolvedDropInFile(l, d.Suffix))
		srv := ResolvedServer(l)
		dns := Check{Name: "resolved dns", Detail: srv + " is not a global DNS server in `resolvectl dns`", hook: HookReloadResolved}
		if out, err := m.env.Run.Run(ctx, "", "resolvectl", "dns"); err != nil {
			dns.Detail = err.Error()
		} else if globalHas(out, srv) {
			dns = Check{Name: dns.Name, OK: true, Detail: "global DNS " + srv}
		}
		dom := Check{Name: "search domain", Detail: d.Suffix + " is not a global domain in `resolvectl domain`", hook: HookReloadResolved}
		if out, err := m.env.Run.Run(ctx, "", "resolvectl", "domain"); err != nil {
			dom.Detail = err.Error()
		} else if globalHas(out, d.Suffix) {
			dom = Check{Name: dom.Name, OK: true, Detail: d.Suffix}
		}
		checks = append(checks, dns, dom)
	case BackendHosts:
		path, _ := resolveInRoot(m.env.Root, HostsPath)
		data, err := os.ReadFile(path)
		c := Check{Name: "hosts block", Detail: HostsPath + ": no localdns block"}
		if err != nil {
			c.Detail = err.Error()
		} else if got, ok := HostsBlock(data); ok {
			if slices.Equal(got, HostsLines(d.Suffix, d.Hosts)) {
				c = Check{Name: c.Name, OK: true, Detail: fmt.Sprintf("%s: %d names", HostsPath, len(got))}
			} else {
				c.Detail = HostsPath + ": localdns block is out of date"
			}
		}
		checks = append(checks, c)
	}
	return checks
}

// order is the SearchOrder for the dynamic-store entry (0 = none).
func (m *Manager) order() int {
	if m.set.SearchFirst {
		return SearchFirstOrder
	}
	return 0
}

var reSearchLine = regexp.MustCompile(`^\s*search domain\[(\d+)\]\s*:\s*(\S+)\s*$`)

// searchList returns the search domains of the first resolver in `scutil
// --dns` output (the default resolver: the list used for bare names).
func searchList(out string) []string {
	var list []string
	inFirst := false
	for l := range strings.SplitSeq(out, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "resolver #") {
			if inFirst {
				break
			}
			inFirst = true
			continue
		}
		if t == "" && len(list) > 0 {
			break
		}
		if m := reSearchLine.FindStringSubmatch(l); inFirst && m != nil {
			list = append(list, m[2])
		}
	}
	return list
}

// settleDelay is how long Apply waits before re-checking right after a change.
var settleDelay = time.Second

func changedAny(hooks map[string]bool) bool {
	for h, on := range hooks {
		if on && h != "" {
			return true
		}
	}
	return false
}

func allOK(cs []Check) bool {
	for _, c := range cs {
		if !c.OK {
			return false
		}
	}
	return true
}

// globalHas reports whether the "Global:" line of resolvectl dns/domain
// output lists v.
func globalHas(out, v string) bool {
	for l := range strings.SplitSeq(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "Global:")
		if ok && slices.Contains(strings.Fields(rest), v) {
			return true
		}
	}
	return false
}
