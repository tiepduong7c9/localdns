package sysdns

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// fakeRunner records commands and simulates just enough of scutil,
// systemctl and resolvectl for the integration logic.
type fakeRunner struct {
	root string

	mu    sync.Mutex
	calls []string
	store map[string]map[string][]string // scutil dynamic store

	noSearchMerge bool // configd does not merge the supplemental search domain
	resolvedDNS   string
	resolvedDom   string
	fail          map[string]error // command line prefix → error
}

func newFake(root string) *fakeRunner {
	return &fakeRunner{root: root, store: map[string]map[string][]string{}, fail: map[string]error{}}
}

func (f *fakeRunner) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	if stdin != "" {
		line += " <<< " + strings.ReplaceAll(strings.TrimSpace(stdin), "\n", "; ")
	}
	f.calls = append(f.calls, line)
	for p, err := range f.fail {
		if strings.HasPrefix(line, p) {
			return "", err
		}
	}
	switch {
	case name == "scutil" && len(args) == 0:
		return f.scutil(stdin), nil
	case name == "scutil" && len(args) == 1 && args[0] == "--dns":
		return f.scutilDNS(), nil
	case name == "systemctl" && strings.Join(args, " ") == "reload-or-restart systemd-resolved":
		f.resolvedDNS, f.resolvedDom = "", ""
		data, err := os.ReadFile(filepath.Join(f.root, ResolvedDropIn))
		if err == nil {
			for l := range strings.SplitSeq(string(data), "\n") {
				if v, ok := strings.CutPrefix(l, "DNS="); ok {
					f.resolvedDNS = v
				}
				if v, ok := strings.CutPrefix(l, "Domains="); ok {
					f.resolvedDom = v
				}
			}
		}
		return "", nil
	case name == "resolvectl" && args[0] == "dns":
		return fmt.Sprintf("Global: %s\nLink 2 (eth0): 192.168.1.1\n", f.resolvedDNS), nil
	case name == "resolvectl" && args[0] == "domain":
		return fmt.Sprintf("Global: %s\nLink 2 (eth0): home.arpa\n", f.resolvedDom), nil
	}
	return "", nil
}

func (f *fakeRunner) scutil(stdin string) string {
	var d map[string][]string
	for l := range strings.SplitSeq(stdin, "\n") {
		fs := strings.Fields(l)
		switch {
		case len(fs) == 0:
		case fs[0] == "show" && len(fs) == 2:
			v, ok := f.store[fs[1]]
			if !ok {
				return "  No such key\n"
			}
			return renderDict(v)
		case fs[0] == "d.init":
			d = map[string][]string{}
		case fs[0] == "d.add" && len(fs) >= 4:
			d[fs[1]] = fs[3:]
		case fs[0] == "set" && len(fs) == 2:
			f.store[fs[1]] = d
		case fs[0] == "remove" && len(fs) == 2:
			delete(f.store, fs[1])
		}
	}
	return ""
}

func renderDict(d map[string][]string) string {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("<dictionary> {\n")
	for _, k := range keys {
		if k == "ServerPort" {
			fmt.Fprintf(&b, "  %s : %s\n", k, d[k][0])
			continue
		}
		fmt.Fprintf(&b, "  %s : <array> {\n", k)
		for i, v := range d[k] {
			fmt.Fprintf(&b, "    %d : %s\n", i, v)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// scutilDNS renders a `scutil --dns`-like report from the store plus the
// /etc/resolver files under root.
func (f *fakeRunner) scutilDNS() string {
	var b strings.Builder
	b.WriteString("DNS configuration\n\nresolver #1\n  search domain[0] : home.arpa\n")
	n := 1
	for _, d := range f.store {
		if !f.noSearchMerge {
			for _, s := range d["SearchDomains"] {
				n++
				fmt.Fprintf(&b, "  search domain[%d] : %s\n", n-1, s)
			}
		}
	}
	b.WriteString("  nameserver[0] : 192.168.1.1\n\n")
	i := 2
	for _, d := range f.store {
		for _, m := range d["SupplementalMatchDomains"] {
			fmt.Fprintf(&b, "resolver #%d\n  domain   : %s\n  nameserver[0] : %s\n  port     : %s\n\n", i, m, d["ServerAddresses"][0], d["ServerPort"][0])
			i++
		}
	}
	return b.String()
}

func (f *fakeRunner) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

func hasCall(calls []string, prefix string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func init() { settleDelay = 10 * time.Millisecond }
