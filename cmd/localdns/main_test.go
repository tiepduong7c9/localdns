package main

import (
	"bytes"
	"context"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tiepduong7c9/localdns/internal/server"
)

func TestParseArgsInterleaved(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	c := fs.String("comment", "", "")
	f := fs.Bool("force", false, "")
	pos, err := parseArgs(fs, []string{"plex", "--comment", "tv box", "192.168.1.20", "--force"})
	if err != nil || len(pos) != 2 || pos[0] != "plex" || pos[1] != "192.168.1.20" || *c != "tv box" || !*f {
		t.Errorf("pos=%v comment=%q force=%v err=%v", pos, *c, *f, err)
	}
	if _, err := parseArgs(fs, []string{"--nope"}); err == nil {
		t.Error("unknown flag accepted")
	}
}

// startServer runs a main node on loopback with a temp data dir.
func startServer(t *testing.T) (addr, dataDir string) {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.SelfIP = "192.168.1.10"
	cfg.SelfName = "nas"
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), cfg.DataDir
}

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return out.String(), errb.String(), code
}

func TestCLIAgainstServer(t *testing.T) {
	addr, dir := startServer(t)
	common := []string{"--server", addr, "--data-dir", dir}
	cli := func(args ...string) (string, string, int) {
		return runCLI(t, append(args, common...)...)
	}

	out, errOut, code := cli("names", "add", "plex", "192.168.1.20", "--comment", "media")
	if code != 0 || !strings.Contains(out, "added plex → 192.168.1.20") {
		t.Fatalf("names add: code %d out %q err %q", code, out, errOut)
	}
	// Conflict with the main node's own name, then force.
	_, errOut, code = cli("names", "add", "nas", "192.168.1.11")
	if code != 1 || !strings.Contains(errOut, "--force") {
		t.Errorf("conflict: code %d err %q", code, errOut)
	}
	out, _, code = cli("names", "add", "--force", "nas", "192.168.1.11")
	if code != 0 || !strings.Contains(out, "renamed to nas-2") {
		t.Errorf("force: code %d out %q", code, out)
	}

	out, _, code = cli("names", "ls")
	for _, want := range []string{"plex.lan", "192.168.1.20", "manual", "media", "nas-2.lan", "auto", `wanted "nas"`} {
		if !strings.Contains(out, want) {
			t.Errorf("names ls missing %q:\n%s", want, out)
		}
	}
	if code != 0 {
		t.Errorf("names ls code %d", code)
	}

	out, _, code = cli("status")
	if code != 0 || !strings.Contains(out, "nodes:") || !strings.Contains(out, "warnings:") {
		t.Errorf("status: code %d\n%s", code, out)
	}

	out, _, code = cli("nodes", "rename", "nas-2", "diskstation")
	if code != 0 || !strings.Contains(out, "is now diskstation") {
		t.Errorf("rename: code %d out %q", code, out)
	}
	out, _, _ = cli("nodes", "ls")
	if !strings.Contains(out, "diskstation (main)") {
		t.Errorf("nodes ls:\n%s", out)
	}

	out, _, code = cli("names", "rm", "plex")
	if code != 0 || !strings.Contains(out, "removed plex") {
		t.Errorf("rm: code %d out %q", code, out)
	}
	_, _, code = cli("names", "rm", "plex")
	if code != 1 {
		t.Errorf("rm missing: code %d", code)
	}

	// server token reads the file; --rotate goes through the API.
	tok1, _, code := cli("server", "token")
	if code != 0 || !strings.HasPrefix(tok1, "ldj1-") {
		t.Errorf("server token: %q code %d", tok1, code)
	}
	tok2, errOut, code := cli("server", "token", "--rotate")
	if code != 0 || !strings.HasPrefix(tok2, "ldj1-") || tok1 == tok2 {
		t.Errorf("rotate: %q %q code %d", tok2, errOut, code)
	}
	tok3, _, _ := cli("server", "token")
	if tok3 != tok2 {
		t.Error("server token does not show the rotated token")
	}
}

func TestCLIAdminTokenSources(t *testing.T) {
	addr, dir := startServer(t)
	raw, err := os.ReadFile(filepath.Join(dir, server.AdminTokenFile))
	if err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()

	// No token anywhere → error with a hint.
	_, errOut, code := runCLI(t, "status", "--server", addr, "--data-dir", empty)
	if code != 1 || !strings.Contains(errOut, "admin token") {
		t.Errorf("missing token: code %d err %q", code, errOut)
	}
	// --admin-token-file.
	f := filepath.Join(empty, "tok")
	os.WriteFile(f, raw, 0o600)
	if _, errOut, code := runCLI(t, "status", "--server", addr, "--admin-token-file", f); code != 0 {
		t.Errorf("token file: code %d err %q", code, errOut)
	}
	// Environment variable.
	t.Setenv("LOCALDNS_ADMIN_TOKEN", strings.TrimSpace(string(raw)))
	if _, errOut, code := runCLI(t, "status", "--server", addr, "--data-dir", empty); code != 0 {
		t.Errorf("env token: code %d err %q", code, errOut)
	}
}

func TestCLIUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"names"},
		{"names", "add", "onlyname", "--data-dir", "/nonexistent"},
	} {
		if _, _, code := runCLI(t, args...); code == 0 {
			t.Errorf("%v: exit code 0", args)
		}
	}
	if out, _, code := runCLI(t, "version"); code != 0 || !strings.Contains(out, "localdns dev") {
		t.Errorf("version: %q %d", out, code)
	}
}

func TestServerConfigFromDataDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "server.conf"), []byte("suffix = \"home.arpa\"\nlisten = \":9999\"\n"), 0o644)
	cfg, err := serverConfig("", dir, map[string]bool{"data-dir": true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Suffix != "home.arpa" || cfg.Listen != ":9999" || cfg.DataDir != dir {
		t.Errorf("cfg = %+v", cfg)
	}
}
