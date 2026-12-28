// Package service installs and removes the agent as a system service
// (DESIGN.md §9.6): a launchd daemon on macOS, a systemd unit on Linux.
// Like sysdns, every path is relative to Env.Root and every command goes
// through Env.Run, so tests use a temp dir and a fake runner.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tiepduong7c9/localdns/internal/fsutil"
	"github.com/tiepduong7c9/localdns/internal/sysdns"
)

// Fixed install locations (logical paths).
const (
	Label        = "localdns.agent"
	PlistPath    = "/Library/LaunchDaemons/localdns.agent.plist"
	UnitName     = "localdns-agent.service"
	UnitPath     = "/etc/systemd/system/" + UnitName
	BinaryPath   = "/usr/local/bin/localdns"
	LogPath      = "/var/log/localdns.log" // macOS; Linux logs to the journal
	ManifestFile = "install.json"          // in the agent state dir
)

// Env is where install/uninstall act. The zero value is the real system.
type Env struct {
	Root string        // "" = "/"
	GOOS string        // "" = runtime.GOOS
	Run  sysdns.Runner // nil = sysdns.ExecRunner
	Out  io.Writer     // progress lines; nil = discard
	// Sleep waits between launchctl retries; nil = time.Sleep.
	Sleep func(time.Duration)
}

func (e Env) defaults() Env {
	if e.Root == "" {
		e.Root = "/"
	}
	if e.GOOS == "" {
		e.GOOS = runtime.GOOS
	}
	if e.Run == nil {
		e.Run = sysdns.ExecRunner{}
	}
	if e.Out == nil {
		e.Out = io.Discard
	}
	if e.Sleep == nil {
		e.Sleep = time.Sleep
	}
	return e
}

func (e Env) path(logical string) string { return filepath.Join(e.Root, logical) }

func (e Env) say(format string, args ...any) { fmt.Fprintf(e.Out, "  - "+format+"\n", args...) }

// ServiceFile returns the service definition path for the OS.
func ServiceFile(goos string) string {
	if goos == "darwin" {
		return PlistPath
	}
	return UnitPath
}

// Plist is the launchd daemon definition. KeepAlive restarts the agent if
// it dies; `launchctl bootout` sends SIGTERM, so the agent cleans up.
func Plist(binary, config string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- managed by localdns: removed by "localdns uninstall" -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlEscape(binary) + `</string>
		<string>agent</string>
		<string>-config</string>
		<string>` + xmlEscape(config) + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>20</integer>
	<key>StandardOutPath</key>
	<string>` + LogPath + `</string>
	<key>StandardErrorPath</key>
	<string>` + LogPath + `</string>
</dict>
</plist>
`
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// Unit is the systemd unit. A clean `systemctl stop` (SIGTERM) lets the
// agent remove its DNS changes; Restart=on-failure restarts it after a crash.
// On a main node the agent starts after the server (ordering only; the
// agent works without it and retries).
func Unit(binary, config string) string {
	return `# managed by localdns: removed by "localdns uninstall"
[Unit]
Description=localdns agent (stable names for LAN machines)
Documentation=https://github.com/tiepduong7c9/localdns
Wants=network-online.target
After=network-online.target systemd-resolved.service localdns-server.service

[Service]
Type=simple
ExecStart=` + systemdQuote(binary) + ` agent -config ` + systemdQuote(config) + `
Restart=on-failure
RestartSec=5
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
`
}

func systemdQuote(s string) string {
	if !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// Manifest (install.json) records what install put in place, so uninstall
// removes only that.
type Manifest struct {
	Format          int       `json:"format"`
	Binary          string    `json:"binary"`           // installed binary path
	BinaryInstalled bool      `json:"binary_installed"` // install copied it (uninstall removes it)
	ServiceFile     string    `json:"service_file"`
	Config          string    `json:"config"`
	Installed       time.Time `json:"installed"`
}

// Install describes an agent installation.
type Install struct {
	Executable string // the running binary (real path, outside Root)
	ConfigPath string // logical, e.g. /etc/localdns/agent.conf
	Config     []byte // agent.conf content
	StateDir   string // logical agent state dir (manifest goes there)
}

// Check reports whether this system can run the service at all.
func (e Env) Check() error {
	e = e.defaults()
	switch e.GOOS {
	case "darwin":
		return nil
	case "linux":
		if _, err := os.Stat(e.path("/run/systemd/system")); err != nil {
			return errors.New("systemd is not running on this system; run `localdns agent` from your init system instead (see README)")
		}
		return nil
	}
	return fmt.Errorf("installing a service is not supported on %s yet", e.GOOS)
}

// Plan lists what Install will change, for the "re-run with sudo" message.
func (e Env) Plan(in Install) []string {
	e = e.defaults()
	p := []string{
		fmt.Sprintf("write %s (mode 0600; holds the join token)", in.ConfigPath),
		fmt.Sprintf("copy this binary to %s", BinaryPath),
	}
	if e.GOOS == "darwin" {
		p = append(p,
			fmt.Sprintf("install the launchd daemon %s and start it (logs: %s)", PlistPath, LogPath),
			"the agent then writes /etc/resolver/<suffix> and a search domain in the dynamic store (removed when it stops)")
	} else {
		p = append(p,
			fmt.Sprintf("install the systemd unit %s, enable and start it", UnitPath),
			"the agent then adds a systemd-resolved drop-in, or a block in /etc/hosts (removed when it stops)")
	}
	return p
}

// Install writes the config, binary and service file and (re)starts the
// service. Re-running it upgrades in place.
func (e Env) Install(ctx context.Context, in Install) error {
	e = e.defaults()
	if err := e.Check(); err != nil {
		return err
	}
	// Config.
	if err := os.MkdirAll(e.path(filepath.Dir(in.ConfigPath)), 0o755); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(e.path(in.ConfigPath), in.Config, 0o600); err != nil {
		return err
	}
	e.say("wrote %s", in.ConfigPath)

	// Binary.
	old, _ := readManifest(e.path(filepath.Join(in.StateDir, ManifestFile)))
	m := Manifest{Format: 1, Binary: BinaryPath, BinaryInstalled: old.BinaryInstalled, ServiceFile: ServiceFile(e.GOOS), Config: in.ConfigPath, Installed: time.Now()}
	dst := e.path(BinaryPath)
	if same(in.Executable, dst) {
		e.say("binary already at %s", BinaryPath)
	} else {
		data, err := os.ReadFile(in.Executable)
		if err != nil {
			return fmt.Errorf("reading this binary: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		// A binary that was there before the agent and that install did
		// not put there (the main node's server binary, when an agent is
		// upgraded on the main node) is replaced but stays foreign:
		// uninstall must not delete the server's binary.
		_, statErr := os.Stat(dst)
		foreign := statErr == nil && !old.BinaryInstalled
		if err := fsutil.WriteFileAtomic(dst, data, 0o755); err != nil {
			return err
		}
		if foreign {
			e.say("replaced %s (it was there before the agent; uninstall keeps it)", BinaryPath)
		} else {
			m.BinaryInstalled = true
			e.say("installed %s", BinaryPath)
		}
	}

	// Manifest before the service, so a failed start can still be uninstalled.
	if err := os.MkdirAll(e.path(in.StateDir), 0o755); err != nil {
		return err
	}
	if err := writeManifest(e.path(filepath.Join(in.StateDir, ManifestFile)), m); err != nil {
		return err
	}

	// Service.
	if e.GOOS == "darwin" {
		if err := e.writeServiceFile(PlistPath, Plist(BinaryPath, in.ConfigPath)); err != nil {
			return err
		}
		e.Run.Run(ctx, "", "launchctl", "bootout", "system/"+Label) // not loaded: fine
		e.Run.Run(ctx, "", "launchctl", "enable", "system/"+Label)
		var err error
		for i := range 5 { // bootstrap fails while the old instance is still exiting
			if _, err = e.Run.Run(ctx, "", "launchctl", "bootstrap", "system", PlistPath); err == nil {
				break
			}
			if i < 4 {
				e.Sleep(time.Second)
			}
		}
		if err != nil {
			return fmt.Errorf("starting the daemon: %w", err)
		}
		e.say("started launchd daemon %s", Label)
		return nil
	}
	if err := e.writeServiceFile(UnitPath, Unit(BinaryPath, in.ConfigPath)); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", UnitName}, {"restart", UnitName}} {
		if _, err := e.Run.Run(ctx, "", "systemctl", args...); err != nil {
			return err
		}
	}
	e.say("enabled and started %s", UnitName)
	return nil
}

func (e Env) writeServiceFile(logical, content string) error {
	if err := os.MkdirAll(e.path(filepath.Dir(logical)), 0o755); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(e.path(logical), []byte(content), 0o644); err != nil {
		return err
	}
	e.say("wrote %s", logical)
	return nil
}

func same(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}

func readManifest(p string) (Manifest, error) {
	var m Manifest
	data, err := os.ReadFile(p)
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(data, &m)
}

func writeManifest(p string, m Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p, append(data, '\n'), 0o644)
}

// Uninstall describes a removal. The callbacks keep this package free of
// agent/sysdns logic; nil callbacks are skipped.
type Uninstall struct {
	ConfigPath string // logical
	StateDir   string // logical
	Purge      bool   // also delete the config and the state dir

	WaitStopped func(ctx context.Context) error             // after the service stop
	Cleanup     func(ctx context.Context) ([]string, error) // undo applied.json
	Deregister  func(ctx context.Context) error             // best effort
}

// Agent state files, deleted on --purge.
var stateFiles = []string{"agent.json", "map.json", "status.json", "applied.json", ManifestFile}

// isAgentTemp reports whether name is a temp file of an atomic write of
// one of the agent's state files (fsutil.WriteFileAtomic: ".<file>.tmp-*").
func isAgentTemp(name string) bool {
	for _, f := range stateFiles {
		if strings.HasPrefix(name, "."+f+".tmp-") {
			return true
		}
	}
	return false
}

// Uninstall stops the service, undoes every recorded DNS change, removes
// what install put in place and, with Purge, the config and state. It goes
// on after errors and returns them all.
func (e Env) Uninstall(ctx context.Context, u Uninstall) error {
	e = e.defaults()
	var errs []error
	note := func(err error) {
		if err != nil {
			errs = append(errs, err)
			fmt.Fprintf(e.Out, "  ! %v\n", err)
		}
	}
	mpath := e.path(filepath.Join(u.StateDir, ManifestFile))
	m, merr := readManifest(mpath)

	// 1. Stop the service (the agent removes its changes on SIGTERM).
	svc := ServiceFile(e.GOOS)
	if e.GOOS == "darwin" {
		if _, err := e.Run.Run(ctx, "", "launchctl", "bootout", "system/"+Label); err == nil {
			e.say("stopped launchd daemon %s", Label)
		}
	} else if e.GOOS == "linux" {
		if _, err := e.Run.Run(ctx, "", "systemctl", "disable", "--now", UnitName); err == nil {
			e.say("stopped and disabled %s", UnitName)
		}
	}
	if u.WaitStopped != nil {
		note(u.WaitStopped(ctx))
	}

	// 2. Undo whatever is still recorded (crash leftovers, kept hosts block).
	if u.Cleanup != nil {
		done, err := u.Cleanup(ctx)
		for _, d := range done {
			e.say("removed %s", d)
		}
		note(err)
	}

	// 3. Deregister (best effort: the server may be unreachable).
	if u.Deregister != nil {
		if err := u.Deregister(ctx); err != nil {
			fmt.Fprintf(e.Out, "  ! could not deregister from the main node (remove it there with `localdns nodes rm`): %v\n", err)
		}
	}

	// 4. Service file and binary.
	if data, err := os.ReadFile(e.path(svc)); err == nil {
		if strings.Contains(string(data), "managed by localdns") {
			note(os.Remove(e.path(svc)))
			e.say("removed %s", svc)
			if e.GOOS == "linux" {
				e.Run.Run(ctx, "", "systemctl", "daemon-reload")
			}
		} else {
			note(fmt.Errorf("%s was not written by localdns; left in place", svc))
		}
	}
	if merr == nil && m.BinaryInstalled && m.Binary != "" {
		if err := os.Remove(e.path(m.Binary)); err == nil {
			e.say("removed %s", m.Binary)
		} else if !errors.Is(err, os.ErrNotExist) {
			note(err)
		}
	}
	os.Remove(mpath)

	// 5. Config and state.
	if !u.Purge {
		fmt.Fprintf(e.Out, "  kept %s and %s (node identity); use --purge to delete them\n", u.ConfigPath, u.StateDir)
		return errors.Join(errs...)
	}
	if err := os.Remove(e.path(u.ConfigPath)); err == nil {
		e.say("removed %s", u.ConfigPath)
	}
	os.Remove(e.path(filepath.Dir(u.ConfigPath))) // only if empty
	dir := e.path(u.StateDir)
	for _, f := range stateFiles {
		os.Remove(filepath.Join(dir, f))
	}
	if entries, err := os.ReadDir(dir); err == nil {
		// Leftover temp files of the agent's own atomic writes only: on a
		// main node with a legacy shared state dir, the server's temp files
		// (".state.json.tmp-…", possibly being written right now) stay.
		for _, ent := range entries {
			if isAgentTemp(ent.Name()) {
				os.Remove(filepath.Join(dir, ent.Name()))
			}
		}
	}
	if err := os.Remove(dir); err == nil {
		e.say("removed %s", u.StateDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(e.Out, "  kept %s: it contains files localdns did not create\n", u.StateDir)
	}
	if e.GOOS == "darwin" {
		if os.Remove(e.path(LogPath)) == nil {
			e.say("removed %s", LogPath)
		}
	}
	return errors.Join(errs...)
}
