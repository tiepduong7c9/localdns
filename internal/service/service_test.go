package service

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRun struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]int // command prefix → number of times to fail
}

func (f *fakeRun) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	for p, n := range f.fail {
		if strings.HasPrefix(line, p) && n != 0 {
			f.fail[p] = n - 1
			return "", errors.New(line + ": failed")
		}
	}
	return "", nil
}

type rig struct {
	root, exe string
	run       *fakeRun
	out       *bytes.Buffer
	env       Env
}

func newRig(t *testing.T, goos string) *rig {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "localdns")
	os.WriteFile(exe, []byte("#!binary"), 0o755)
	if goos == "linux" {
		os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755)
	}
	r := &rig{root: root, exe: exe, run: &fakeRun{fail: map[string]int{}}, out: &bytes.Buffer{}}
	r.env = Env{Root: root, GOOS: goos, Run: r.run, Out: r.out, Sleep: func(time.Duration) {}}
	return r
}

func (r *rig) read(p string) string {
	b, err := os.ReadFile(filepath.Join(r.root, p))
	if err != nil {
		return ""
	}
	return string(b)
}

func (r *rig) exists(p string) bool {
	_, err := os.Stat(filepath.Join(r.root, p))
	return err == nil
}

const (
	confPath = "/etc/localdns/agent.conf"
	conf     = "server = \"192.168.1.10\"\njoin_token = \"ldj1-x\"\n"
)

func (r *rig) install(t *testing.T, state string) {
	t.Helper()
	err := r.env.Install(context.Background(), Install{Executable: r.exe, ConfigPath: confPath, Config: []byte(conf), StateDir: state})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPlistAndUnitContent(t *testing.T) {
	p := Plist(BinaryPath, confPath)
	for _, want := range []string{
		"<string>localdns.agent</string>",
		"<string>/usr/local/bin/localdns</string>\n\t\t<string>agent</string>\n\t\t<string>-config</string>\n\t\t<string>/etc/localdns/agent.conf</string>",
		"<key>RunAtLoad</key>\n\t<true/>", "<key>KeepAlive</key>\n\t<true/>",
		"<string>/var/log/localdns.log</string>", "managed by localdns",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q", want)
		}
	}
	if strings.Contains(Plist("/a&b", confPath), "/a&b") {
		t.Error("plist not XML-escaped")
	}
	u := Unit(BinaryPath, confPath)
	for _, want := range []string{
		"ExecStart=/usr/local/bin/localdns agent -config /etc/localdns/agent.conf\n",
		"Restart=on-failure\n", "WantedBy=multi-user.target\n", "After=network-online.target systemd-resolved.service localdns-server.service\n",
		"# managed by localdns",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if !strings.Contains(Unit(BinaryPath, "/etc/my conf"), `-config "/etc/my conf"`) {
		t.Error("unit path not quoted")
	}
}

func TestInstallUninstallMacOS(t *testing.T) {
	r := newRig(t, "darwin")
	state := "/Library/Application Support/localdns"
	r.run.fail["launchctl bootstrap"] = 2 // old instance still exiting
	r.install(t, state)

	if r.read(confPath) != conf {
		t.Error("config not written")
	}
	if fi, _ := os.Stat(filepath.Join(r.root, confPath)); fi.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v", fi.Mode().Perm())
	}
	if r.read(BinaryPath) != "#!binary" {
		t.Error("binary not copied")
	}
	if fi, _ := os.Stat(filepath.Join(r.root, BinaryPath)); fi.Mode().Perm() != 0o755 {
		t.Errorf("binary mode %v", fi.Mode().Perm())
	}
	if r.read(PlistPath) != Plist(BinaryPath, confPath) {
		t.Error("plist content")
	}
	calls := strings.Join(r.run.calls, "\n")
	want := "launchctl bootout system/localdns.agent\nlaunchctl enable system/localdns.agent\n" +
		"launchctl bootstrap system /Library/LaunchDaemons/localdns.agent.plist\n" +
		"launchctl bootstrap system /Library/LaunchDaemons/localdns.agent.plist\n" +
		"launchctl bootstrap system /Library/LaunchDaemons/localdns.agent.plist"
	if calls != want {
		t.Errorf("calls:\n%s", calls)
	}
	m, err := readManifest(filepath.Join(r.root, state, ManifestFile))
	if err != nil || !m.BinaryInstalled || m.ServiceFile != PlistPath {
		t.Errorf("manifest %+v %v", m, err)
	}

	// Uninstall without purge keeps config and identity.
	os.WriteFile(filepath.Join(r.root, state, "agent.json"), []byte("{}"), 0o600)
	r.run.calls = nil
	var order []string
	err = r.env.Uninstall(context.Background(), Uninstall{
		ConfigPath: confPath, StateDir: state,
		WaitStopped: func(context.Context) error { order = append(order, "wait"); return nil },
		Cleanup: func(context.Context) ([]string, error) {
			order = append(order, "cleanup")
			return []string{"file /etc/resolver/lan"}, nil
		},
		Deregister: func(context.Context) error { order = append(order, "deregister"); return errors.New("unreachable") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "wait,cleanup,deregister" {
		t.Errorf("order %v", order)
	}
	if r.run.calls[0] != "launchctl bootout system/localdns.agent" {
		t.Errorf("calls %q", r.run.calls)
	}
	if r.exists(PlistPath) || r.exists(BinaryPath) || r.exists(filepath.Join(state, ManifestFile)) {
		t.Error("service file, binary or manifest left")
	}
	if !r.exists(confPath) || !r.exists(filepath.Join(state, "agent.json")) {
		t.Error("removed config/state without --purge")
	}
	out := r.out.String()
	for _, w := range []string{"removed file /etc/resolver/lan", "could not deregister", "--purge"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}

	// Purge removes the rest.
	if err := r.env.Uninstall(context.Background(), Uninstall{ConfigPath: confPath, StateDir: state, Purge: true}); err != nil {
		t.Fatal(err)
	}
	if r.exists("/etc/localdns") || r.exists(state) {
		t.Error("purge left config dir or state dir")
	}
}

func TestInstallLinux(t *testing.T) {
	r := newRig(t, "linux")
	r.install(t, "/var/lib/localdns")
	if r.read(UnitPath) != Unit(BinaryPath, confPath) {
		t.Error("unit content")
	}
	want := "systemctl daemon-reload\nsystemctl enable localdns-agent.service\nsystemctl restart localdns-agent.service"
	if got := strings.Join(r.run.calls, "\n"); got != want {
		t.Errorf("calls:\n%s", got)
	}
	// Server data in the same (legacy, shared) dir survives a purge, also
	// a temp file of a state.json write in progress; the agent's go.
	os.WriteFile(filepath.Join(r.root, "var/lib/localdns/state.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(r.root, "var/lib/localdns/.state.json.tmp-123"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(r.root, "var/lib/localdns/map.json"), []byte("{}"), 0o644)
	os.WriteFile(filepath.Join(r.root, "var/lib/localdns/.agent.json.tmp-456"), []byte("{}"), 0o600)
	r.run.calls = nil
	if err := r.env.Uninstall(context.Background(), Uninstall{ConfigPath: confPath, StateDir: "/var/lib/localdns", Purge: true}); err != nil {
		t.Fatal(err)
	}
	if r.run.calls[0] != "systemctl disable --now localdns-agent.service" || r.run.calls[1] != "systemctl daemon-reload" {
		t.Errorf("calls %q", r.run.calls)
	}
	if r.exists(UnitPath) || r.exists(BinaryPath) || r.exists("var/lib/localdns/map.json") {
		t.Error("left files")
	}
	if !r.exists("var/lib/localdns/state.json") || !r.exists("var/lib/localdns/.state.json.tmp-123") {
		t.Error("purge deleted a file it does not own")
	}
	if r.exists("var/lib/localdns/.agent.json.tmp-456") {
		t.Error("purge left the agent's temp file")
	}
}

func TestInstallLinuxWithoutSystemd(t *testing.T) {
	r := newRig(t, "linux")
	os.RemoveAll(filepath.Join(r.root, "run"))
	err := r.env.Install(context.Background(), Install{Executable: r.exe, ConfigPath: confPath, Config: []byte(conf), StateDir: "/var/lib/localdns"})
	if err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("err = %v", err)
	}
	if r.exists(confPath) {
		t.Error("changed files before failing")
	}
}

func TestReinstallFromInstalledBinary(t *testing.T) {
	r := newRig(t, "linux")
	r.install(t, "/var/lib/localdns")
	r.exe = filepath.Join(r.root, BinaryPath) // run the installed copy again
	r.install(t, "/var/lib/localdns")
	m, _ := readManifest(filepath.Join(r.root, "var/lib/localdns", ManifestFile))
	if !m.BinaryInstalled {
		t.Error("reinstall forgot that install copied the binary")
	}
	if !strings.Contains(r.out.String(), "binary already at") {
		t.Error(r.out.String())
	}
}

// On the main node the server's binary is already at BinaryPath. An agent
// installed (or upgraded by install.sh) from another copy replaces it, but
// uninstall must keep it; a binary the agent's install put there still goes.
func TestInstallKeepsPreexistingBinaryOnUninstall(t *testing.T) {
	r := newRig(t, "linux")
	dst := filepath.Join(r.root, BinaryPath)
	os.MkdirAll(filepath.Dir(dst), 0o755)
	os.WriteFile(dst, []byte("server binary"), 0o755)
	r.install(t, "/var/lib/localdns-agent")
	r.install(t, "/var/lib/localdns-agent") // upgrade: still foreign
	m, _ := readManifest(filepath.Join(r.root, "var/lib/localdns-agent", ManifestFile))
	if m.BinaryInstalled {
		t.Error("pre-existing binary recorded as installed by the agent")
	}
	if got := r.read(BinaryPath); got == "server binary" {
		t.Error("binary not replaced")
	}
	if !strings.Contains(r.out.String(), "uninstall keeps it") {
		t.Error(r.out.String())
	}
	if err := r.env.Uninstall(context.Background(), Uninstall{ConfigPath: confPath, StateDir: "/var/lib/localdns-agent"}); err != nil {
		t.Fatal(err)
	}
	if !r.exists(BinaryPath) {
		t.Error("uninstall deleted the binary the agent did not install")
	}

	// A machine where the agent's own install put the binary: an upgrade
	// keeps that, so uninstall still removes it.
	r2 := newRig(t, "linux")
	r2.install(t, "/var/lib/localdns-agent")
	r2.install(t, "/var/lib/localdns-agent")
	m, _ = readManifest(filepath.Join(r2.root, "var/lib/localdns-agent", ManifestFile))
	if !m.BinaryInstalled {
		t.Error("upgrade forgot that install copied the binary")
	}
}

func TestUninstallLeavesForeignServiceFile(t *testing.T) {
	r := newRig(t, "linux")
	os.MkdirAll(filepath.Join(r.root, "etc/systemd/system"), 0o755)
	os.WriteFile(filepath.Join(r.root, UnitPath), []byte("[Unit]\n"), 0o644)
	err := r.env.Uninstall(context.Background(), Uninstall{ConfigPath: confPath, StateDir: "/var/lib/localdns"})
	if err == nil || !r.exists(UnitPath) {
		t.Errorf("foreign unit: err %v", err)
	}
}
