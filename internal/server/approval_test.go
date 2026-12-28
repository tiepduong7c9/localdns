package server

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/join"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func apiCode(err error) string {
	var e *client.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func newJoinReq(n byte, host string) join.Request {
	return join.Request{NodeID: nodeID(n), Hostname: host, OS: "linux", Version: "test", IP: ip("192.168.1.50")}
}

// fakeClock is a settable clock for the join store.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestApprovalFlow(t *testing.T) {
	ts := startServer(t, "")
	req := newJoinReq(1, "fedora-vm")
	req.Name = "fedora"
	sess, err := join.Start(ctx(t), ts.addr, req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(token.FormatFingerprint(sess.Pin()), token.FormatFingerprint(ts.Fingerprint())) {
		t.Fatal("session pinned a different certificate")
	}
	pend, err := ts.admin().Joins(ctx(t))
	if err != nil || len(pend) != 1 {
		t.Fatalf("pending = %+v, %v", pend, err)
	}
	p := pend[0]
	if p.Code != sess.Code() || p.Hostname != "fedora-vm" || p.RequestedName != "fedora" || p.IP != ip("192.168.1.50") ||
		p.Source != ip("127.0.0.1") || p.OS != "linux" || p.Existing != "" {
		t.Fatalf("pending entry %+v, agent code %s", p, sess.Code())
	}
	if st, _ := ts.admin().Status(ctx(t)); st.Joins == nil || !st.Joins.Enabled || st.Joins.Pending != 1 {
		t.Fatalf("status joins = %+v", st.Joins)
	}

	type result struct {
		res api.RegisterResponse
		err error
	}
	done := make(chan result, 1)
	go func() {
		r, err := sess.Wait(ctx(t))
		done <- result{r, err}
	}()
	time.Sleep(100 * time.Millisecond) // the agent is long-polling now
	ar, err := ts.admin().ApproveJoin(ctx(t), join.FormatCode(sess.Code()), "other-name")
	if err != nil || ar.Node.Name != "other-name" || ar.FQDN != "other-name.lan" {
		t.Fatalf("approve = %+v, %v", ar, err)
	}
	r := <-done
	if r.err != nil || r.res.Name != "other-name" || r.res.NodeKey == "" {
		t.Fatalf("wait = %+v, %v", r.res, r.err)
	}
	// The node key works, over a connection pinned to what the session saw.
	hb, err := client.New(ts.addr, sess.Pin(), r.res.NodeKey).Heartbeat(ctx(t), api.HeartbeatRequest{IP: ip("192.168.1.50")})
	if err != nil || hb.Name != "other-name" {
		t.Fatalf("heartbeat = %+v, %v", hb, err)
	}
	// Approved requests are no longer listed; a second approval fails.
	if pend, _ := ts.admin().Joins(ctx(t)); len(pend) != 0 {
		t.Fatalf("still pending: %+v", pend)
	}
	if _, err := ts.admin().ApproveJoin(ctx(t), sess.Code(), ""); apiCode(err) != api.CodeJoinState {
		t.Fatalf("second approve: %v", err)
	}
	st, _ := ts.admin().Status(ctx(t))
	if st.Joins.Pending != 0 || len(st.Joins.Recent) != 1 || st.Joins.Recent[0].Action != "approved" ||
		st.Joins.Recent[0].Name != "other-name" || st.Joins.Recent[0].Code != sess.Code() {
		t.Fatalf("recent = %+v", st.Joins)
	}
}

func TestApprovalShowsRejoin(t *testing.T) {
	ts := startServer(t, "")
	registerNode(t, ts, 1, "box", "192.168.1.5")
	if _, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "box")); err != nil {
		t.Fatal(err)
	}
	pend, _ := ts.admin().Joins(ctx(t))
	if len(pend) != 1 || pend[0].Existing != "box" {
		t.Fatalf("pending = %+v", pend)
	}
}

func TestApprovalDeny(t *testing.T) {
	ts := startServer(t, "")
	sess, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "intruder"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.admin().DenyJoin(ctx(t), sess.Code()); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Wait(ctx(t)); !errors.Is(err, join.ErrDenied) {
		t.Fatalf("wait after deny: %v", err)
	}
	if _, err := ts.admin().ApproveJoin(ctx(t), sess.Code(), ""); apiCode(err) != api.CodeJoinState {
		t.Fatalf("approve after deny: %v", err)
	}
	if err := ts.admin().DenyJoin(ctx(t), sess.Code()); apiCode(err) != api.CodeJoinState {
		t.Fatalf("deny twice: %v", err)
	}
	if ns, _ := ts.admin().Nodes(ctx(t)); len(ns) != 0 {
		t.Fatalf("denied node registered: %+v", ns)
	}
	st, _ := ts.admin().Status(ctx(t))
	if len(st.Joins.Recent) != 1 || st.Joins.Recent[0].Action != "denied" {
		t.Fatalf("recent = %+v", st.Joins.Recent)
	}
}

func TestApprovalWrongCode(t *testing.T) {
	ts := startServer(t, "")
	sess, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "box"))
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if sess.Code() == wrong {
		wrong = "000001"
	}
	_, err = ts.admin().ApproveJoin(ctx(t), wrong, "")
	if apiCode(err) != api.CodeJoinUnknown || !strings.Contains(err.Error(), "NOT talking to this main node") {
		t.Fatalf("wrong code: %v", err)
	}
	for _, bad := range []string{"12345", "1234567", "abcdef"} {
		if _, err := ts.admin().ApproveJoin(ctx(t), bad, ""); apiCode(err) != api.CodeInvalid {
			t.Errorf("code %q: %v", bad, err)
		}
	}
	// An invalid --name keeps the request pending.
	if _, err := ts.admin().ApproveJoin(ctx(t), sess.Code(), "bad_name!"); apiCode(err) != api.CodeInvalid {
		t.Fatalf("bad name: %v", err)
	}
	if pend, _ := ts.admin().Joins(ctx(t)); len(pend) != 1 {
		t.Fatalf("request gone after a bad name: %+v", pend)
	}
}

func TestApprovalAdminOnly(t *testing.T) {
	ts := startServer(t, "")
	for _, tok := range []string{"", ts.JoinToken()} {
		if _, err := ts.client(tok).Joins(ctx(t)); apiStatus(err) != 401 {
			t.Errorf("list with %q: %v", tok, err)
		}
		if _, err := ts.client(tok).ApproveJoin(ctx(t), "123456", ""); apiStatus(err) != 401 {
			t.Errorf("approve with %q: %v", tok, err)
		}
	}
}

func TestApprovalDisabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RegisterSelf = false
	cfg.ApprovalJoin = false
	ts := startServerCfg(t, cfg)
	_, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "box"))
	if apiCode(err) != api.CodeJoinDisabled {
		t.Fatalf("start: %v", err)
	}
	st, _ := ts.admin().Status(ctx(t))
	if st.Joins == nil || st.Joins.Enabled {
		t.Fatalf("status joins = %+v", st.Joins)
	}
	// Join tokens keep working.
	registerNode(t, ts, 2, "tokenbox", "192.168.1.6")
}

func TestApprovalLimits(t *testing.T) {
	ts := startServer(t, "")
	var sessions []*join.Session
	for i := range MaxJoinsPerIP {
		s, err := join.Start(ctx(t), ts.addr, newJoinReq(byte(i+1), "box"))
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, s)
	}
	if _, err := join.Start(ctx(t), ts.addr, newJoinReq(9, "box")); apiCode(err) != api.CodeJoinFull {
		t.Fatalf("over the per-IP limit: %v", err)
	}
	// Withdrawing frees the slot, but every start counts towards the rate limit.
	for _, s := range sessions {
		if err := s.Cancel(ctx(t)); err != nil {
			t.Fatal(err)
		}
	}
	for i := MaxJoinsPerIP; i < JoinStartsPerIP; i++ {
		s, err := join.Start(ctx(t), ts.addr, newJoinReq(byte(i), "box"))
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		s.Cancel(ctx(t))
	}
	if _, err := join.Start(ctx(t), ts.addr, newJoinReq(9, "box")); apiCode(err) != api.CodeRateLimited {
		t.Fatalf("over the rate limit: %v", err)
	}
}

func TestApprovalOverallLimit(t *testing.T) {
	ts := startServer(t, "")
	// Fill the store with requests from other addresses.
	ts.joins.mu.Lock()
	for i := range MaxJoins {
		ts.joins.reqs[randomID()] = &joinReq{src: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), state: api.JoinPending,
			code: "x", expires: time.Now().Add(time.Minute), changed: make(chan struct{})}
	}
	ts.joins.mu.Unlock()
	if _, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "box")); apiCode(err) != api.CodeJoinFull {
		t.Fatalf("over the overall limit: %v", err)
	}
}

func TestApprovalExpiry(t *testing.T) {
	ts := startServer(t, "")
	clk := &fakeClock{t: time.Now()}
	ts.joins = newJoins(clk.now)
	sess, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "slow"))
	if err != nil {
		t.Fatal(err)
	}
	clk.add(JoinTTL + time.Second)
	if pend, _ := ts.admin().Joins(ctx(t)); len(pend) != 0 {
		t.Fatalf("expired request listed: %+v", pend)
	}
	if _, err := ts.admin().ApproveJoin(ctx(t), sess.Code(), ""); apiCode(err) != api.CodeJoinUnknown {
		t.Fatalf("approve expired: %v", err)
	}
	if _, err := sess.Wait(ctx(t)); !errors.Is(err, join.ErrExpired) {
		t.Fatalf("wait expired: %v", err)
	}
	// The rate-limit window has passed too: a new request works.
	clk.add(JoinRateWindow)
	if _, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "slow")); err != nil {
		t.Fatal(err)
	}
}

// rawJoin runs the first step by hand (a misbehaving agent).
func rawJoin(t *testing.T, ts *testServer, nonce []byte) (*client.Client, api.JoinStarted, *certs.TOFU) {
	t.Helper()
	tofu := &certs.TOFU{}
	c := client.NewTLS(ts.addr, tofu.Config(), "")
	st, err := c.JoinStart(ctx(t), api.JoinRequest{NodeID: nodeID(1), Hostname: "raw", AgentCommit: hex.EncodeToString(join.AgentCommit(nonce))})
	if err != nil {
		t.Fatal(err)
	}
	return c.WithToken(st.RequestID), st, tofu
}

func TestApprovalCommitmentEnforced(t *testing.T) {
	ts := startServer(t, "")
	nA := join.NewNonce()
	c, _, _ := rawJoin(t, ts, nA)
	// Polling before the reveal: not pending yet, nothing listed.
	if st, err := c.JoinStatus(ctx(t), 0); err != nil || st.State != api.JoinCommitted {
		t.Fatalf("status before reveal = %+v, %v", st, err)
	}
	if pend, _ := ts.admin().Joins(ctx(t)); len(pend) != 0 {
		t.Fatalf("unrevealed request listed: %+v", pend)
	}
	// An agent cannot pick another nonce after seeing the server's commitment.
	other := join.NewNonce()
	if _, err := c.JoinReveal(ctx(t), api.JoinReveal{AgentNonce: hex.EncodeToString(other)}); apiCode(err) != api.CodeCommitMismatch {
		t.Fatalf("reveal with another nonce: %v", err)
	}
	// The request is gone: the right nonce no longer helps.
	if _, err := c.JoinReveal(ctx(t), api.JoinReveal{AgentNonce: hex.EncodeToString(nA)}); apiCode(err) != api.CodeJoinUnknown {
		t.Fatalf("reveal after mismatch: %v", err)
	}
}

func TestApprovalReplay(t *testing.T) {
	ts := startServer(t, "")
	nA := join.NewNonce()
	c, _, _ := rawJoin(t, ts, nA)
	if _, err := c.JoinReveal(ctx(t), api.JoinReveal{AgentNonce: hex.EncodeToString(nA)}); err != nil {
		t.Fatal(err)
	}
	// A second reveal (replayed) is refused.
	if _, err := c.JoinReveal(ctx(t), api.JoinReveal{AgentNonce: hex.EncodeToString(nA)}); apiCode(err) != api.CodeJoinState {
		t.Fatalf("second reveal: %v", err)
	}
	// Unknown request IDs are refused and count as failed authentication.
	bad := client.New(ts.addr, ts.Fingerprint(), randomID())
	for range 10 {
		if _, err := bad.JoinStatus(ctx(t), 0); apiCode(err) != api.CodeJoinUnknown {
			t.Fatalf("unknown id: %v", err)
		}
	}
	if _, err := bad.JoinStatus(ctx(t), 0); apiStatus(err) != 429 {
		t.Fatalf("guessing ids is not rate limited: %v", err)
	}
}

func TestApprovalCodeCollision(t *testing.T) {
	ts := startServer(t, "")
	nA := join.NewNonce()
	c, st, tofu := rawJoin(t, ts, nA)
	// Compute the code the server will derive (only possible with the
	// server's nonce, i.e. in a test) and plant a pending request with it.
	ts.joins.mu.Lock()
	j := ts.joins.reqs[joinKey(st.RequestID)]
	code := join.Transcript{CertSHA256: join.CertSHA256(tofu.Cert()), RequestID: st.RequestID, NodeID: nodeID(1), Hostname: "raw",
		AgentCommit: j.agentCommit, ServerCommit: j.serverCommit, AgentNonce: nA, ServerNonce: j.serverNonce}.Code()
	ts.joins.reqs["planted"] = &joinReq{src: ip("10.0.0.1"), state: api.JoinPending, code: code,
		expires: time.Now().Add(time.Minute), changed: make(chan struct{})}
	ts.joins.mu.Unlock()
	if _, err := c.JoinReveal(ctx(t), api.JoinReveal{AgentNonce: hex.EncodeToString(nA)}); apiCode(err) != api.CodeCodeCollision {
		t.Fatalf("colliding code: %v", err)
	}
}

func TestApprovalValidation(t *testing.T) {
	ts := startServer(t, "")
	c := client.NewTLS(ts.addr, (&certs.TOFU{}).Config(), "")
	commit := hex.EncodeToString(join.AgentCommit(join.NewNonce()))
	for _, req := range []api.JoinRequest{
		{NodeID: "short", Hostname: "x", AgentCommit: commit},
		{NodeID: nodeID(1), Hostname: "evil\x1b[2J", AgentCommit: commit},
		{NodeID: nodeID(1), Hostname: "x", RequestedName: "bad name", AgentCommit: commit},
		{NodeID: nodeID(1), Hostname: "x", AgentCommit: "abcd"},
		{NodeID: nodeID(1), Hostname: "x", IP: ip("::1"), AgentCommit: commit},
	} {
		if _, err := c.JoinStart(ctx(t), req); apiCode(err) != api.CodeInvalid {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

func TestApprovalWaitHonoursContext(t *testing.T) {
	ts := startServer(t, "")
	sess, err := join.Start(ctx(t), ts.addr, newJoinReq(1, "box"))
	if err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := sess.Wait(c); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait: %v", err)
	}
}
