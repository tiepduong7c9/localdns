package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/server"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func TestRetryReach(t *testing.T) {
	oldSleep, oldWait := sleep, reachWait
	var pauses []time.Duration
	sleep = func(d time.Duration) { pauses = append(pauses, d) }
	reachWait = 5 * time.Second
	t.Cleanup(func() { sleep, reachWait = oldSleep, oldWait })

	refused := errors.New("connection refused")
	calls := 0
	err := retryReach(context.Background(), func(context.Context) error {
		calls++
		if calls < 3 {
			return refused
		}
		return nil
	})
	if err != nil || calls != 3 || len(pauses) != 2 {
		t.Fatalf("up after 2 failures: err %v, calls %d, pauses %v", err, calls, pauses)
	}

	pauses, calls = nil, 0
	err = retryReach(context.Background(), func(context.Context) error { calls++; return refused })
	if !errors.Is(err, refused) {
		t.Fatalf("never up: err %v", err)
	}
	var total time.Duration
	for _, p := range pauses {
		total += p
	}
	if total > reachWait || total < reachWait-time.Second || pauses[0] > 200*time.Millisecond {
		t.Errorf("never up: pauses %v (total %v), want short first pause and about %v in all", pauses, total, reachWait)
	}
	if calls != len(pauses)+1 {
		t.Errorf("calls %d, pauses %d", calls, len(pauses))
	}

	// A cancelled context stops at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pauses, calls = nil, 0
	retryReach(ctx, func(context.Context) error { calls++; return refused })
	if calls != 1 || len(pauses) != 0 {
		t.Errorf("cancelled: calls %d, pauses %v", calls, pauses)
	}
}

// The real case: `systemctl start localdns-server` immediately followed by
// `localdns install --server 127.0.0.1:7053`. The server starts listening a
// moment after the check began; install must not warn.
func TestCheckMainNodeWaitsForStartingServer(t *testing.T) {
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.SelfIP = "192.168.1.10"
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "join.token"))
	if err != nil {
		t.Fatal(err)
	}
	jt, err := token.Parse(strings.TrimSpace(string(raw)), token.Join)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(700 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Errorf("listen again on %s: %v", addr, err)
			return
		}
		s.Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })

	var b strings.Builder
	start := time.Now()
	checkMainNode(&b, agent.Config{Server: addr}, jt.Fingerprint)
	if b.Len() != 0 {
		t.Errorf("warned although the server came up after %v: %q", time.Since(start), b.String())
	}
}

func TestCheckMainNodeWarnsAfterRetries(t *testing.T) {
	old := reachWait
	reachWait = 400 * time.Millisecond
	t.Cleanup(func() { reachWait = old })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	var b strings.Builder
	start := time.Now()
	checkMainNode(&b, agent.Config{Server: addr}, make([]byte, token.FingerprintLen))
	took := time.Since(start)
	want := "warning: main node " + addr + " is not reachable now ("
	if !strings.HasPrefix(b.String(), want) || !strings.Contains(b.String(), "the agent will keep trying") {
		t.Errorf("output %q, want the warning", b.String())
	}
	if took < 300*time.Millisecond || took > 3*time.Second {
		t.Errorf("warned after %v, want after about %v of retries", took, reachWait)
	}
}
