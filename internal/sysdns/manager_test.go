package sysdns

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	macListen   = netip.MustParseAddrPort("127.0.0.1:5335")
	linuxListen = netip.MustParseAddrPort("127.0.0.153:53")
	ctx         = context.Background()
)

type rig struct {
	root, state string
	run         *fakeRunner
	env         Env
}

func newRig(t *testing.T, goos string) *rig {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/hosts"), []byte("127.0.0.1 localhost\n"), 0o644)
	r := &rig{root: root, state: t.TempDir(), run: newFake(root)}
	r.env = Env{Root: root, GOOS: goos, Run: r.run}
	return r
}

func (r *rig) manager(t *testing.T, mode string, listen netip.AddrPort, keep bool) *Manager {
	t.Helper()
	m, err := NewManager(r.env, Settings{Mode: mode, Listen: listen, KeepHostsOnStop: keep, StateDir: r.state})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (r *rig) read(p string) string {
	data, err := os.ReadFile(filepath.Join(r.root, p))
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(data)
}

func (r *rig) exists(p string) bool {
	_, err := os.Lstat(filepath.Join(r.root, p))
	return err == nil
}

func (r *rig) applied(t *testing.T) []string {
	t.Helper()
	a, err := ReadApplied(r.state)
	if err != nil {
		t.Fatal(err)
	}
	return describe(a.Changes)
}

func lan(hosts ...Host) Desired { return Desired{Suffix: "lan", Hosts: hosts} }

func host(name, ip string) Host { return Host{Name: name, IP: netip.MustParseAddr(ip)} }

func TestSelectBackend(t *testing.T) {
	mk := func(t *testing.T, goos string, setup func(root string)) Env {
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		if setup != nil {
			setup(root)
		}
		return Env{Root: root, GOOS: goos}
	}
	link := func(target string) func(string) {
		return func(root string) { os.Symlink(target, filepath.Join(root, "etc/resolv.conf")) }
	}
	file := func(content string) func(string) {
		return func(root string) { os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte(content), 0o644) }
	}
	tests := []struct {
		goos  string
		setup func(string)
		mode  string
		want  string // "" = error
	}{
		{"darwin", nil, ModeAuto, BackendMacOS},
		{"darwin", nil, ModeResolver, BackendMacOS},
		{"darwin", nil, ModeHosts, BackendHosts},
		{"darwin", nil, ModeOff, BackendOff},
		{"linux", link("../run/systemd/resolve/stub-resolv.conf"), ModeAuto, BackendResolved},
		{"linux", link("/run/systemd/resolve/stub-resolv.conf"), ModeResolver, BackendResolved},
		{"linux", link("/run/systemd/resolve/resolv.conf"), ModeAuto, BackendHosts}, // resolved bypassed
		{"linux", link("/run/NetworkManager/resolv.conf"), ModeAuto, BackendHosts},
		{"linux", file("# static\nnameserver 127.0.0.53\noptions edns0\n"), ModeAuto, BackendResolved},
		{"linux", file("nameserver 192.168.1.1\n"), ModeAuto, BackendHosts},
		{"linux", file("nameserver 192.168.1.1\n"), ModeResolver, ""},
		{"linux", nil, ModeAuto, BackendHosts},
		{"linux", nil, ModeHosts, BackendHosts},
		{"windows", nil, ModeAuto, ""},
		{"windows", nil, ModeHosts, ""},
		{"darwin", nil, "magic", ""},
	}
	for _, tt := range tests {
		got, err := SelectBackend(mk(t, tt.goos, tt.setup), tt.mode)
		if (err != nil) != (tt.want == "") || got != tt.want {
			t.Errorf("%s %s: got %q, %v; want %q", tt.goos, tt.mode, got, err, tt.want)
		}
	}
}

func TestParseScutilDict(t *testing.T) {
	out := "<dictionary> {\n  SearchDomains : <array> {\n    0 : lan\n  }\n  ServerAddresses : <array> {\n    0 : 127.0.0.1\n  }\n  ServerPort : 5335\n  SupplementalMatchDomains : <array> {\n    0 : lan\n  }\n}\n"
	got, ok := parseScutilDict(out)
	if !ok || !dictHas(got, scutilWant(macListen, "lan", 0)) {
		t.Errorf("got %v %v", got, ok)
	}
	if dictHas(got, scutilWant(macListen, "home", 0)) {
		t.Error("matched another suffix")
	}
	if dictHas(got, scutilWant(macListen, "lan", SearchFirstOrder)) {
		t.Error("matched without SearchOrder")
	}
	got["SearchOrder"] = []string{"1000"}
	if dictHas(got, scutilWant(macListen, "lan", 0)) || !dictHas(got, scutilWant(macListen, "lan", 1000)) {
		t.Error("SearchOrder not compared")
	}
	if _, ok := parseScutilDict("  No such key\n"); ok {
		t.Error("missing key parsed")
	}
}

func TestMacOSApplyStop(t *testing.T) {
	r := newRig(t, "darwin")
	m := r.manager(t, ModeAuto, macListen, false)
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if got, want := r.read("etc/resolver/lan"), "# managed by localdns — removed when the agent stops\nnameserver 127.0.0.1\nport 5335\n"; got != want {
		t.Errorf("resolver file %q", got)
	}
	calls := r.run.take()
	for _, c := range []string{
		"scutil <<< d.init; d.add ServerAddresses * 127.0.0.1; d.add ServerPort # 5335; d.add SupplementalMatchDomains * lan; d.add SearchDomains * lan; set State:/Network/Service/localdns/DNS; quit",
		"dscacheutil -flushcache", "killall -HUP mDNSResponder", "scutil --dns",
	} {
		if !hasCall(calls, c) {
			t.Errorf("missing call %q in %q", c, calls)
		}
	}
	st := m.Status()
	if !st.Applied || !st.Healthy || st.Backend != BackendMacOS || len(st.Checks) != 4 {
		t.Errorf("status %+v", st)
	}
	if got := r.applied(t); strings.Join(got, ",") != "directory /etc/resolver,file /etc/resolver/lan,dynamic store key "+ScutilKey {
		t.Errorf("applied %q", got)
	}

	// Idempotent: nothing is rewritten, no cache flush.
	if err := m.Apply(ctx, lan(host("x", "1.2.3.4"))); err != nil {
		t.Fatal(err)
	}
	calls = r.run.take()
	if hasCall(calls, "scutil <<< d.init") || hasCall(calls, "dscacheutil") {
		t.Errorf("second apply changed things: %q", calls)
	}

	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if r.exists("etc/resolver") {
		t.Error("/etc/resolver left behind")
	}
	if len(r.run.store) != 0 {
		t.Errorf("dynamic store key left: %v", r.run.store)
	}
	if !hasCall(r.run.take(), "killall -HUP mDNSResponder") {
		t.Error("no cache flush on stop")
	}
	if r.exists(filepath.Join(r.state, AppliedFile)) || len(r.applied(t)) != 0 {
		t.Error("applied.json not cleared")
	}
	if st := m.Status(); st.Applied || st.Healthy {
		t.Errorf("status after stop %+v", st)
	}
}

func TestMacOSKeepsExistingResolverDir(t *testing.T) {
	r := newRig(t, "darwin")
	os.MkdirAll(filepath.Join(r.root, "etc/resolver"), 0o755)
	os.WriteFile(filepath.Join(r.root, "etc/resolver/corp"), []byte("nameserver 10.0.0.1\n"), 0o644)
	m := r.manager(t, ModeResolver, macListen, false)
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if got := r.applied(t); len(got) != 2 {
		t.Errorf("recorded a dir it did not create: %q", got)
	}
	m.Stop(ctx)
	if r.read("etc/resolver/corp") != "nameserver 10.0.0.1\n" || r.exists("etc/resolver/lan") {
		t.Error("stop touched the wrong files")
	}
}

func TestForeignFileIsNeverTouched(t *testing.T) {
	r := newRig(t, "darwin")
	os.MkdirAll(filepath.Join(r.root, "etc/resolver"), 0o755)
	os.WriteFile(filepath.Join(r.root, "etc/resolver/lan"), []byte("nameserver 192.168.1.1\n"), 0o644)
	m := r.manager(t, ModeAuto, macListen, false)
	err := m.Apply(ctx, lan())
	if err == nil || !strings.Contains(err.Error(), "not written by localdns") {
		t.Fatalf("err = %v", err)
	}
	if st := m.Status(); st.Applied || st.Healthy || st.Error == "" {
		t.Errorf("status %+v", st)
	}
	for _, c := range r.applied(t) {
		if strings.Contains(c, "/etc/resolver/lan") {
			t.Error("foreign file recorded")
		}
	}
	m.Stop(ctx)
	if r.read("etc/resolver/lan") != "nameserver 192.168.1.1\n" {
		t.Error("foreign file changed")
	}
	// Even if applied.json claims it, undo leaves an unmarked file alone.
	os.WriteFile(filepath.Join(r.state, AppliedFile), []byte(`{"format":1,"changes":[{"kind":"file","path":"/etc/resolver/lan"}]}`), 0o644)
	if _, err := Cleanup(ctx, r.env, r.state); err != nil {
		t.Fatal(err)
	}
	if r.read("etc/resolver/lan") != "nameserver 192.168.1.1\n" {
		t.Error("cleanup removed a foreign file")
	}
}

func TestMacOSSearchDomainNotMerged(t *testing.T) {
	r := newRig(t, "darwin")
	r.run.noSearchMerge = true
	m := r.manager(t, ModeAuto, macListen, false)
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if !st.Applied || st.Healthy {
		t.Fatalf("status %+v", st)
	}
	for _, c := range st.Checks {
		if c.OK != (c.Name != "search domain") {
			t.Errorf("check %+v", c)
		}
	}
	// A failing check must not trigger cache flushes on every apply.
	r.run.take()
	m.Apply(ctx, lan())
	if hasCall(r.run.take(), "killall") {
		t.Error("flush on unchanged apply")
	}
}

func TestResolvedApplyStop(t *testing.T) {
	r := newRig(t, "linux")
	os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(r.root, "etc/resolv.conf"))
	m := r.manager(t, ModeAuto, linuxListen, false)
	if m.Backend() != BackendResolved {
		t.Fatal(m.Backend())
	}
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if got, want := r.read("etc/systemd/resolved.conf.d/localdns.conf"), "# managed by localdns — removed when the agent stops\n[Resolve]\nDNS=127.0.0.153\nDomains=lan\n"; got != want {
		t.Errorf("drop-in %q", got)
	}
	calls := r.run.take()
	if !hasCall(calls, "systemctl reload-or-restart systemd-resolved") || hasCall(calls, "dscacheutil") { // apply waits: checks follow
		t.Errorf("calls %q", calls)
	}
	if st := m.Status(); !st.Healthy {
		t.Errorf("status %+v", st)
	}
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if hasCall(r.run.take(), "systemctl") {
		t.Error("reload on unchanged apply")
	}
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if r.exists("etc/systemd/resolved.conf.d") {
		t.Error("drop-in dir left")
	}
	// Stop queues the reload (--no-block): waiting would deadlock against
	// the agent's own stop job (the unit is After=systemd-resolved).
	if !hasCall(r.run.take(), "systemctl --no-block reload-or-restart systemd-resolved") {
		t.Error("no non-blocking reload on stop")
	}
}

func TestResolvedNonStandardPortAndReloadFailure(t *testing.T) {
	r := newRig(t, "linux")
	os.WriteFile(filepath.Join(r.root, "etc/resolv.conf"), []byte("nameserver 127.0.0.53\n"), 0o644)
	r.run.fail["systemctl"] = errors.New("systemctl: unit not found")
	m := r.manager(t, ModeResolver, netip.MustParseAddrPort("127.0.0.153:5335"), false)
	err := m.Apply(ctx, lan())
	if err == nil || !strings.Contains(err.Error(), "unit not found") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(r.read(ResolvedDropIn), "DNS=127.0.0.153:5335\n") {
		t.Error(r.read(ResolvedDropIn))
	}
	if st := m.Status(); st.Applied || st.Healthy {
		t.Errorf("status %+v", st)
	}
}

// A crash between writing the drop-in and reloading resolved: the next run
// finds the file unchanged, sees resolved does not use it, reloads once.
func TestResolvedReloadAfterCrash(t *testing.T) {
	r := newRig(t, "linux")
	os.Symlink("/run/systemd/resolve/stub-resolv.conf", filepath.Join(r.root, "etc/resolv.conf"))
	r.manager(t, ModeAuto, linuxListen, false).Apply(ctx, lan())
	r.run.resolvedDNS, r.run.resolvedDom = "", "" // resolved restarted without our config
	r.run.take()
	m := r.manager(t, ModeAuto, linuxListen, false)
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if !hasCall(r.run.take(), "systemctl reload-or-restart") || !m.Status().Healthy {
		t.Errorf("not repaired: %+v", m.Status())
	}
}

func TestHostsModeApplyUpdateStop(t *testing.T) {
	r := newRig(t, "linux")
	m := r.manager(t, ModeAuto, linuxListen, false)
	if m.Backend() != BackendHosts {
		t.Fatal(m.Backend())
	}
	if err := m.Apply(ctx, lan(host("plex", "192.168.1.20"), host("test-vm1", "192.168.1.31"))); err != nil {
		t.Fatal(err)
	}
	want := "127.0.0.1 localhost\n" + HostsBegin + "\n192.168.1.20    plex.lan plex\n192.168.1.31    test-vm1.lan test-vm1\n" + HostsEnd + "\n"
	if got := r.read("etc/hosts"); got != want {
		t.Errorf("hosts\n%s", got)
	}
	if !m.Status().Healthy {
		t.Errorf("status %+v", m.Status())
	}
	// Someone edits the file outside the block meanwhile; the map changes.
	data := strings.Replace(r.read("etc/hosts"), "127.0.0.1 localhost\n", "127.0.0.1 localhost\n10.0.0.9 printer\n", 1)
	os.WriteFile(filepath.Join(r.root, "etc/hosts"), []byte(data), 0o644)
	if err := m.Apply(ctx, lan(host("test-vm1", "192.168.1.99"))); err != nil {
		t.Fatal(err)
	}
	want = "127.0.0.1 localhost\n10.0.0.9 printer\n" + HostsBegin + "\n192.168.1.99    test-vm1.lan test-vm1\n" + HostsEnd + "\n"
	if got := r.read("etc/hosts"); got != want {
		t.Errorf("hosts after update\n%s", got)
	}
	if calls := r.run.take(); len(calls) != 0 {
		t.Errorf("linux hosts mode ran commands: %q", calls)
	}
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.read("etc/hosts"); got != "127.0.0.1 localhost\n10.0.0.9 printer\n" {
		t.Errorf("hosts after stop %q", got)
	}
}

func TestHostsKeepOnStopThenCleanup(t *testing.T) {
	r := newRig(t, "darwin")
	m := r.manager(t, ModeHosts, macListen, true)
	m.Apply(ctx, lan(host("a", "10.0.0.1")))
	if !hasCall(r.run.take(), "killall -HUP mDNSResponder") {
		t.Error("macOS hosts write without cache flush")
	}
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.read("etc/hosts"), "a.lan a") {
		t.Error("block removed despite keep_hosts_on_stop")
	}
	if got := r.applied(t); len(got) != 1 {
		t.Errorf("kept block not recorded: %q", got)
	}
	done, err := Cleanup(ctx, r.env, r.state)
	if err != nil || len(done) != 1 {
		t.Fatal(done, err)
	}
	if r.read("etc/hosts") != "127.0.0.1 localhost\n" {
		t.Errorf("cleanup left %q", r.read("etc/hosts"))
	}
}

func TestHostsUnterminatedBlockIsAnError(t *testing.T) {
	r := newRig(t, "linux")
	bad := "127.0.0.1 localhost\n" + HostsBegin + "\n1.1.1.1 x\n"
	os.WriteFile(filepath.Join(r.root, "etc/hosts"), []byte(bad), 0o644)
	m := r.manager(t, ModeHosts, linuxListen, false)
	if err := m.Apply(ctx, lan(host("a", "10.0.0.1"))); !errors.Is(err, ErrUnterminatedBlock) {
		t.Fatalf("err = %v", err)
	}
	if r.read("etc/hosts") != bad {
		t.Error("file changed")
	}
}

// Crash recovery: a run that died without cleanup left resolver changes;
// the next run (here with another mode and suffix) removes exactly those.
func TestCrashRecoveryReconciles(t *testing.T) {
	r := newRig(t, "darwin")
	r.manager(t, ModeAuto, macListen, false).Apply(ctx, lan()) // then "crash": no Stop
	if !r.exists("etc/resolver/lan") || len(r.run.store) != 1 {
		t.Fatal("setup")
	}
	// Restart with a new suffix: old file goes, new file comes.
	m := r.manager(t, ModeAuto, macListen, false)
	if err := m.Apply(ctx, Desired{Suffix: "home"}); err != nil {
		t.Fatal(err)
	}
	if r.exists("etc/resolver/lan") || !r.exists("etc/resolver/home") {
		t.Error("suffix change not reconciled")
	}
	if d := r.run.store[ScutilKey]; d == nil || d["SearchDomains"][0] != "home" {
		t.Errorf("dynamic store %v", r.run.store)
	}
	// Restart in hosts mode: every resolver change goes.
	m = r.manager(t, ModeHosts, macListen, false)
	if err := m.Apply(ctx, lan(host("a", "10.0.0.1"))); err != nil {
		t.Fatal(err)
	}
	if r.exists("etc/resolver") || len(r.run.store) != 0 {
		t.Errorf("resolver changes left: %v", r.run.store)
	}
	if got := r.applied(t); len(got) != 1 || !strings.Contains(got[0], "/etc/hosts") {
		t.Errorf("applied %q", got)
	}
	// Mode off removes the rest.
	m = r.manager(t, ModeOff, macListen, false)
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.read("etc/hosts"), "localdns") || len(r.applied(t)) != 0 {
		t.Error("mode off left changes")
	}
}

func TestCleanupUndoesEverything(t *testing.T) {
	r := newRig(t, "darwin")
	r.manager(t, ModeAuto, macListen, false).Apply(ctx, lan())
	done, err := Cleanup(ctx, r.env, r.state)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 3 || r.exists("etc/resolver") || len(r.run.store) != 0 {
		t.Errorf("done %q, store %v", done, r.run.store)
	}
	if done, err := Cleanup(ctx, r.env, r.state); err != nil || len(done) != 0 {
		t.Errorf("second cleanup %q %v", done, err)
	}
}

// Write-ahead: if applied.json cannot be written, nothing is changed.
func TestNoChangeWithoutRecord(t *testing.T) {
	r := newRig(t, "darwin")
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	m, err := NewManager(r.env, Settings{Mode: ModeAuto, Listen: macListen, StateDir: r.state})
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(r.state, 0o500)
	defer os.Chmod(r.state, 0o755)
	if err := m.Apply(ctx, lan()); err == nil {
		t.Fatal("no error")
	}
	if r.exists("etc/resolver") || len(r.run.store) != 0 {
		t.Error("changed the system without a record")
	}
}

func TestBadAppliedFile(t *testing.T) {
	r := newRig(t, "darwin")
	os.WriteFile(filepath.Join(r.state, AppliedFile), []byte("{"), 0o644)
	if _, err := NewManager(r.env, Settings{Mode: ModeAuto, Listen: macListen, StateDir: r.state}); err == nil {
		t.Error("corrupt applied.json accepted")
	}
	if _, err := Cleanup(ctx, r.env, r.state); err == nil {
		t.Error("cleanup with corrupt applied.json")
	}
}

func (r *rig) managerWith(t *testing.T, set Settings) *Manager {
	t.Helper()
	set.StateDir = r.state
	m, err := NewManager(r.env, set)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func check(st Status, name string) (Check, bool) {
	for _, c := range st.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return Check{}, false
}

// SearchOrder puts the suffix before other supplemental resolvers' domains
// (a VPN that is not the primary service).
func TestMacOSSearchFirstOrdersSupplementals(t *testing.T) {
	r := newRig(t, "darwin")
	r.run.primary = []string{}
	r.run.vpnDomain, r.run.vpnOrder = "corp.example", 101400

	m := r.managerWith(t, Settings{Mode: ModeAuto, Listen: macListen, SearchFirst: true})
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if !hasCall(r.run.take(), "scutil <<< d.init; d.add ServerAddresses * 127.0.0.1; d.add ServerPort # 5335; d.add SupplementalMatchDomains * lan; d.add SearchDomains * lan; d.add SearchOrder # 1000; set "+ScutilKey) {
		t.Error("SearchOrder not set")
	}
	st := m.Status()
	c, ok := check(st, "search order")
	if !st.Healthy || !ok || !c.OK || c.Warn {
		t.Errorf("status %+v", st)
	}
	if c, _ := check(st, "search domain"); !strings.Contains(c.Detail, "position 1 of 2: lan, corp.example") {
		t.Errorf("search domain detail %q", c.Detail)
	}

	// Turning it off re-sets the key without SearchOrder: lan goes last.
	m = r.managerWith(t, Settings{Mode: ModeAuto, Listen: macListen})
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	if _, has := r.run.store[ScutilKey]["SearchOrder"]; has {
		t.Error("SearchOrder left after turning search_first off")
	}
	st = m.Status()
	if _, ok := check(st, "search order"); ok || !st.Healthy {
		t.Errorf("status without search_first %+v", st)
	}
	if c, _ := check(st, "search domain"); !strings.Contains(c.Detail, "position 2 of 2: corp.example, lan") {
		t.Errorf("search domain detail %q", c.Detail)
	}
}

// Real-Mac finding (2026-12-24): Tailscale was the primary resolver; its
// domain stays first whatever our SearchOrder. That is a warning, not a
// failure: the integration stays healthy.
func TestMacOSPrimaryResolverFirstIsAWarning(t *testing.T) {
	r := newRig(t, "darwin")
	r.run.primary = []string{"tailad2226.ts.net"}
	m := r.managerWith(t, Settings{Mode: ModeAuto, Listen: macListen, SearchFirst: true})
	if err := m.Apply(ctx, lan()); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	c, _ := check(st, "search order")
	if !st.Applied || !st.Healthy || !c.OK || !c.Warn {
		t.Fatalf("status %+v", st)
	}
	if want := "tailad2226.ts.net searched before lan (primary resolver's domains, e.g. a VPN such as Tailscale); bare names that also exist there resolve to it — use name.lan"; c.Detail != want {
		t.Errorf("detail %q", c.Detail)
	}
	// A warning must not trigger the settle re-check or hooks on later applies.
	r.run.take()
	m.Apply(ctx, lan())
	if hasCall(r.run.take(), "killall") {
		t.Error("cache flush on unchanged apply")
	}
}

func TestSearchList(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : tailad2226.ts.net
  search domain[1] : lan
  nameserver[0] : 100.100.100.100
  flags    : Supplemental, Request A records
  order    : 101400

resolver #2
  domain   : lan
  search domain[0] : other
  port     : 5335

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : home.arpa
`
	if got := searchList(out); strings.Join(got, ",") != "tailad2226.ts.net,lan" {
		t.Errorf("got %q", got)
	}
	if got := searchList("DNS configuration\n\nresolver #1\n  nameserver[0] : 1.1.1.1\n"); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}
