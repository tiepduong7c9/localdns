// Package sysdns is the agent's OS integration (DESIGN.md §9): it points the
// operating system's resolver at the agent's loopback DNS responder (macOS
// /etc/resolver + dynamic-store search domain, Linux systemd-resolved
// drop-in) or keeps a managed block in the hosts file.
//
// Every change is recorded in <statedir>/applied.json *before* it is made,
// so a stop, `localdns agent --cleanup` or `localdns uninstall` undoes
// exactly what was done, also after a crash. All file paths are relative to
// Env.Root and all external commands go through Env.Run, so tests run
// against a temp dir and a fake runner.
package sysdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Backends: what a mode turns into on this machine.
const (
	BackendOff      = "off"
	BackendMacOS    = "macos-resolver"   // /etc/resolver/<suffix> + scutil dynamic store
	BackendResolved = "systemd-resolved" // /etc/systemd/resolved.conf.d/localdns.conf
	BackendHosts    = "hosts"            // managed block in /etc/hosts
)

// Modes (agent config `mode`).
const (
	ModeAuto     = "auto"
	ModeResolver = "resolver"
	ModeHosts    = "hosts"
	ModeOff      = "off"
)

// Logical paths (joined with Env.Root) and keys.
const (
	ResolverDir       = "/etc/resolver"
	ResolvedDropInDir = "/etc/systemd/resolved.conf.d"
	ResolvedDropIn    = ResolvedDropInDir + "/localdns.conf"
	HostsPath         = "/etc/hosts"
	ResolvConf        = "/etc/resolv.conf"
	ScutilKey         = "State:/Network/Service/localdns/DNS"

	// Marker is the first line of every file localdns writes; files without
	// it are never changed or deleted.
	Marker = "# managed by localdns"
)

// Runner runs an external command with optional stdin and returns its
// combined output.
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (string, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			msg = ": " + msg
		}
		return string(out), fmt.Errorf("%s %s: %w%s", name, strings.Join(args, " "), err, msg)
	}
	return string(out), nil
}

// Env is where the integration acts: the file system root, the OS and the
// command runner. The zero value means the real system.
type Env struct {
	Root string       // "" = "/"
	GOOS string       // "" = runtime.GOOS
	Run  Runner       // nil = ExecRunner
	Log  *slog.Logger // nil = discard
}

func (e Env) withDefaults() Env {
	if e.Root == "" {
		e.Root = "/"
	}
	if e.GOOS == "" {
		e.GOOS = runtime.GOOS
	}
	if e.Run == nil {
		e.Run = ExecRunner{}
	}
	if e.Log == nil {
		e.Log = slog.New(slog.DiscardHandler)
	}
	return e
}

// path maps a logical absolute path into the root.
func (e Env) path(logical string) string { return filepath.Join(e.Root, logical) }

// SelectBackend turns a configured mode into a backend for this machine
// (DESIGN.md §9): auto = resolver mode where supported (macOS; Linux with
// systemd-resolved), else hosts mode.
func SelectBackend(env Env, mode string) (string, error) {
	env = env.withDefaults()
	supported := env.GOOS == "darwin" || env.GOOS == "linux"
	switch mode {
	case ModeOff:
		return BackendOff, nil
	case ModeHosts:
		if !supported {
			return "", fmt.Errorf("mode hosts is not supported on %s yet", env.GOOS)
		}
		return BackendHosts, nil
	case ModeResolver, ModeAuto:
		switch env.GOOS {
		case "darwin":
			return BackendMacOS, nil
		case "linux":
			if ok, _ := DetectResolved(env); ok {
				return BackendResolved, nil
			}
			if mode == ModeAuto {
				return BackendHosts, nil
			}
			return "", errors.New("mode resolver on Linux needs systemd-resolved (/etc/resolv.conf → /run/systemd/resolve/stub-resolv.conf); editing resolv.conf directly is not supported yet — use mode = auto or hosts")
		}
		return "", fmt.Errorf("mode %s is not supported on %s yet", mode, env.GOOS)
	}
	return "", fmt.Errorf("mode: %q is not auto, resolver, hosts or off", mode)
}

// DetectResolved reports whether this Linux system resolves through
// systemd-resolved's stub: /etc/resolv.conf is a link to
// …/systemd/resolve/stub-resolv.conf, or a copy pointing at 127.0.0.53.
func DetectResolved(env Env) (bool, string) {
	env = env.withDefaults()
	p := env.path(ResolvConf)
	if target, err := os.Readlink(p); err == nil {
		if strings.HasSuffix(filepath.Clean(target), "systemd/resolve/stub-resolv.conf") {
			return true, "/etc/resolv.conf → " + target
		}
		return false, "/etc/resolv.conf → " + target
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return false, "no /etc/resolv.conf"
	}
	for l := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" && f[1] == "127.0.0.53" {
			return true, "/etc/resolv.conf uses 127.0.0.53"
		}
	}
	return false, "/etc/resolv.conf is not managed by systemd-resolved"
}

// Settings configures a Manager.
type Settings struct {
	Mode            string         // auto | resolver | hosts | off
	Listen          netip.AddrPort // the agent's DNS responder
	KeepHostsOnStop bool           // leave the hosts block on a clean stop
	StateDir        string         // where applied.json lives
	// SearchFirst (macOS) gives the dynamic-store entry a low SearchOrder so
	// the suffix comes before other *supplemental* search domains. It cannot
	// beat the primary resolver's domains (see SearchFirstOrder).
	SearchFirst bool
}

// SearchFirstOrder is the SearchOrder used with SearchFirst. configd builds
// the search list from the primary (default) resolver's domains, then
// appends the supplemental resolvers' domains ordered by SearchOrder. A low
// order therefore puts the suffix before other supplemental entries (orders
// around 100000 are common), but never before the primary resolver's
// domains: verified on the user's Mac (2026-12-24), where Tailscale was the
// primary resolver and its domain stayed first despite our order 1000.
// localdns deliberately does not try to become the primary resolver.
const SearchFirstOrder = 1000

// Desired is what the system should point at: the suffix (the server's) and,
// for hosts mode, every name.
type Desired struct {
	Suffix string
	Hosts  []Host
}

// ResolverFile is the content of /etc/resolver/<suffix> (macOS).
func ResolverFile(listen netip.AddrPort) string {
	return fmt.Sprintf("%s — removed when the agent stops\nnameserver %s\nport %d\n", Marker, listen.Addr(), listen.Port())
}

// ResolvedServer is the DNS= value for systemd-resolved: the address, with
// the port only if it is not 53 ("127.0.0.153", "127.0.0.153:5335").
func ResolvedServer(listen netip.AddrPort) string {
	if listen.Port() == 53 {
		return listen.Addr().String()
	}
	return listen.String()
}

// ResolvedDropInFile is the content of the systemd-resolved drop-in.
// Domains=<suffix> (not ~<suffix>) makes the suffix a routing *and* a search
// domain, so bare names work (DESIGN.md §9.2).
func ResolvedDropInFile(listen netip.AddrPort, suffix string) string {
	return fmt.Sprintf("%s — removed when the agent stops\n[Resolve]\nDNS=%s\nDomains=%s\n", Marker, ResolvedServer(listen), suffix)
}

// ScutilScript is the scutil stdin that creates the dynamic-store DNS
// service: supplemental resolver for the suffix plus the suffix as a search
// domain, with SearchOrder if order > 0. It lives in memory only (gone on
// reboot).
func ScutilScript(listen netip.AddrPort, suffix string, order int) string {
	so := ""
	if order > 0 {
		so = fmt.Sprintf("d.add SearchOrder # %d\n", order)
	}
	return fmt.Sprintf("d.init\nd.add ServerAddresses * %s\nd.add ServerPort # %d\nd.add SupplementalMatchDomains * %s\nd.add SearchDomains * %s\n%sset %s\nquit\n",
		listen.Addr(), listen.Port(), suffix, suffix, so, ScutilKey)
}

// scutilWant is the dictionary ScutilScript creates; a nil value means the
// key must be absent.
func scutilWant(listen netip.AddrPort, suffix string, order int) map[string][]string {
	w := map[string][]string{
		"ServerAddresses":          {listen.Addr().String()},
		"ServerPort":               {fmt.Sprint(listen.Port())},
		"SupplementalMatchDomains": {suffix},
		"SearchDomains":            {suffix},
		"SearchOrder":              nil,
	}
	if order > 0 {
		w["SearchOrder"] = []string{fmt.Sprint(order)}
	}
	return w
}

// parseScutilDict parses `scutil` "show <key>" output (a dictionary of
// scalars and arrays). ok=false if the key does not exist.
func parseScutilDict(out string) (map[string][]string, bool) {
	if strings.Contains(out, "No such key") {
		return nil, false
	}
	res := map[string][]string{}
	cur, inArr := "", false
	for l := range strings.SplitSeq(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "" || strings.HasPrefix(l, "<dictionary>"):
		case l == "}":
			inArr = false
		case inArr:
			if _, v, ok := strings.Cut(l, " : "); ok {
				res[cur] = append(res[cur], v)
			}
		default:
			k, v, ok := strings.Cut(l, " : ")
			if !ok {
				continue
			}
			if strings.HasPrefix(v, "<array>") {
				cur, inArr = k, true
				res[k] = []string{}
			} else {
				res[k] = []string{v}
			}
		}
	}
	return res, len(res) > 0
}

func dictHas(got, want map[string][]string) bool {
	for k, w := range want {
		g, ok := got[k]
		if w == nil {
			if ok {
				return false
			}
			continue
		}
		if !ok || strings.Join(g, "\x00") != strings.Join(w, "\x00") {
			return false
		}
	}
	return true
}
