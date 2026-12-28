package server

// Join by approval, server side (DESIGN.md §18). Requests live in memory
// only: a restart drops them (the agents start again).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/join"
	"github.com/tiepduong7c9/localdns/internal/names"
	"github.com/tiepduong7c9/localdns/internal/registry"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// Limits of join by approval.
const (
	JoinTTL         = 10 * time.Minute // a request expires this long after it was made
	MaxJoinsPerIP   = 3                // requests not yet decided, per source IP
	MaxJoins        = 20               // requests not yet decided, overall
	JoinStartsPerIP = 10               // new requests per source IP per JoinRateWindow
	JoinStarts      = 30               // new requests overall per JoinRateWindow
	JoinRateWindow  = 10 * time.Minute
	MaxJoinWait     = 60 * time.Second // long-poll cap of GET /v1/join/status
	recentJoinsMax  = 10
	recentJoinsAge  = 24 * time.Hour
)

type joinReq struct {
	src          netip.Addr
	req          api.JoinRequest
	agentCommit  []byte
	serverNonce  []byte
	serverCommit []byte
	code         string // set at reveal
	state        string // api.JoinCommitted / Pending / Approved / Denied
	created      time.Time
	expires      time.Time
	result       *api.RegisterResponse
	delivered    bool
	changed      chan struct{} // closed on a decision or removal
}

// undecided requests count towards the limits.
func (j *joinReq) undecided() bool {
	return j.state == api.JoinCommitted || j.state == api.JoinPending
}

func (j *joinReq) signal() {
	select {
	case <-j.changed:
	default:
		close(j.changed)
	}
}

// joins holds the requests, keyed by the hex SHA-256 of their request ID:
// the ID is a bearer secret and is not kept.
type joins struct {
	mu      sync.Mutex
	now     func() time.Time
	reqs    map[string]*joinReq
	perIP   *limiter // new requests per source IP
	overall *limiter // new requests overall (key "*")
	recent  []api.JoinEvent
}

func newJoins(now func() time.Time) *joins {
	return &joins{
		now:     now,
		reqs:    map[string]*joinReq{},
		perIP:   newLimiter(JoinStartsPerIP, JoinRateWindow, now),
		overall: newLimiter(JoinStarts, JoinRateWindow, now),
	}
}

func joinKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// expireLocked removes expired requests and returns the ones that were
// waiting for an admin (for the log).
func (js *joins) expireLocked() []*joinReq {
	now := js.now()
	var gone []*joinReq
	for k, j := range js.reqs {
		if now.Before(j.expires) {
			continue
		}
		delete(js.reqs, k)
		j.signal()
		if j.state == api.JoinPending {
			gone = append(gone, j)
		}
	}
	return gone
}

func (js *joins) eventLocked(action string, j *joinReq, name string) {
	ev := api.JoinEvent{Time: js.now(), Action: action, Code: j.code, Name: name, Hostname: j.req.Hostname, Source: j.src}
	js.recent = append([]api.JoinEvent{ev}, js.recent...)
	if len(js.recent) > recentJoinsMax {
		js.recent = js.recent[:recentJoinsMax]
	}
}

// pendingByCodeLocked finds the request waiting for an admin with code.
func (js *joins) pendingByCodeLocked(code string) *joinReq {
	now := js.now()
	for _, j := range js.reqs {
		if j.state == api.JoinPending && j.code == code && now.Before(j.expires) {
			return j
		}
	}
	return nil
}

// sweep drops expired requests (called from the server's sweep loop).
func (s *Server) sweepJoins() {
	s.joins.mu.Lock()
	gone := s.joins.expireLocked()
	s.joins.mu.Unlock()
	for _, j := range gone {
		s.log.Info("join request expired without a decision", "code", j.code, "hostname", j.req.Hostname, "source", j.src)
	}
	s.joins.perIP.cleanup()
	s.joins.overall.cleanup()
}

func (s *Server) joinsStatus() *api.JoinsStatus {
	js := s.joins
	js.mu.Lock()
	defer js.mu.Unlock()
	st := &api.JoinsStatus{Enabled: s.cfg.ApprovalJoin}
	now := js.now()
	for _, j := range js.reqs {
		if j.state == api.JoinPending && now.Before(j.expires) {
			st.Pending++
		}
	}
	for _, ev := range js.recent {
		if now.Sub(ev.Time) <= recentJoinsAge {
			st.Recent = append(st.Recent, ev)
		}
	}
	return st
}

// --- validation of what an unauthenticated client sends ---

// printable reports whether s is short, printable ASCII without control
// characters (it is shown in the admin's terminal).
func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validJoinNodeID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Server) validateJoinRequest(req *api.JoinRequest) (commit []byte, msg string) {
	switch {
	case !validJoinNodeID(req.NodeID):
		return nil, "node_id must be 32 lowercase hex characters"
	case !printable(req.Hostname, 253):
		return nil, "hostname must be printable ASCII, at most 253 characters"
	case !printable(req.OS, 32) || !printable(req.Version, 64):
		return nil, "os/version must be short printable ASCII"
	case req.IP.IsValid() && !req.IP.Unmap().Is4():
		return nil, "ip must be an IPv4 address"
	}
	if req.RequestedName != "" {
		if _, err := names.Canonical(req.RequestedName, s.cfg.Suffix, false); err != nil {
			return nil, "requested_name: " + err.Error()
		}
	}
	c, err := hex.DecodeString(req.AgentCommit)
	if err != nil || len(c) != sha256.Size {
		return nil, "agent_commit must be 64 hex characters"
	}
	return c, ""
}

// --- node side (no auth, rate-limited) ---

func (s *Server) joinEnabled(w http.ResponseWriter) bool {
	if !s.cfg.ApprovalJoin {
		writeError(w, http.StatusForbidden, api.CodeJoinDisabled, "join by approval is disabled on this main node (approval_join = false); use a join token")
		return false
	}
	return true
}

// handleJoinStart is POST /v1/join: the agent's commitment; the server
// answers with a request ID and its own commitment.
func (s *Server) handleJoinStart(w http.ResponseWriter, r *http.Request) {
	if !s.joinEnabled(w) || s.rateLimited(w, r) {
		return
	}
	var req api.JoinRequest
	if !decodeBody(w, r, &req) {
		return
	}
	commit, msg := s.validateJoinRequest(&req)
	if msg != "" {
		writeError(w, http.StatusBadRequest, api.CodeInvalid, msg)
		return
	}
	src := remoteIP(r)
	ipKey := src.String()
	js := s.joins
	js.mu.Lock()
	gone := js.expireLocked()
	perIP, total := 0, 0
	for _, j := range js.reqs {
		if j.undecided() {
			total++
			if j.src == src {
				perIP++
			}
		}
	}
	var status int
	var code, errMsg string
	switch {
	case perIP >= MaxJoinsPerIP:
		status, code, errMsg = http.StatusTooManyRequests, api.CodeJoinFull, "too many join requests from this address are waiting; approve, deny or wait for them to expire (10 min)"
	case total >= MaxJoins:
		status, code, errMsg = http.StatusTooManyRequests, api.CodeJoinFull, "too many join requests are waiting on this main node; try again later or use a join token"
	case js.perIP.blocked(ipKey) || js.overall.blocked("*"):
		status, code, errMsg = http.StatusTooManyRequests, api.CodeRateLimited, "too many join requests recently; try again later or use a join token"
	}
	if status != 0 {
		js.mu.Unlock()
		s.logExpired(gone)
		s.log.Warn("join request refused", "source", src, "hostname", req.Hostname, "reason", code)
		writeError(w, status, code, errMsg)
		return
	}
	js.perIP.fail(ipKey)
	js.overall.fail("*")
	id := randomID()
	now := js.now()
	j := &joinReq{
		src: src, req: req, agentCommit: commit, serverNonce: join.NewNonce(),
		state: api.JoinCommitted, created: now, expires: now.Add(JoinTTL), changed: make(chan struct{}),
	}
	j.serverCommit = join.ServerCommit(j.serverNonce)
	js.reqs[joinKey(id)] = j
	js.mu.Unlock()
	s.logExpired(gone)
	s.log.Info("join request received", "source", src, "hostname", req.Hostname, "requested_name", req.RequestedName, "os", req.OS)
	writeJSON(w, http.StatusCreated, api.JoinStarted{RequestID: id, ServerCommit: hex.EncodeToString(j.serverCommit), Expires: j.expires})
}

func (s *Server) logExpired(gone []*joinReq) {
	for _, j := range gone {
		s.log.Info("join request expired without a decision", "code", j.code, "hostname", j.req.Hostname, "source", j.src)
	}
}

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// joinHandler gets the request ID (bearer) and the request's map key.
type joinHandler func(w http.ResponseWriter, r *http.Request, id, key string)

// joinAuth finds the request named by the bearer request ID. Unknown IDs
// count as failed authentication (rate limiter), so IDs cannot be guessed.
func (s *Server) joinAuth(h joinHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.joinEnabled(w) || s.rateLimited(w, r) {
			return
		}
		id := bearer(r)
		key := joinKey(id)
		s.joins.mu.Lock()
		j := s.joins.reqs[key]
		live := j != nil && s.joins.now().Before(j.expires)
		s.joins.mu.Unlock()
		if !live {
			s.lim.fail(remoteIP(r).String())
			writeError(w, http.StatusNotFound, api.CodeJoinUnknown, "unknown or expired join request; start again")
			return
		}
		h(w, r, id, key)
	}
}

// handleJoinReveal is POST /v1/join/reveal: the agent opens its commitment;
// the request becomes visible to the admin with its code, and the server
// reveals its nonce.
func (s *Server) handleJoinReveal(w http.ResponseWriter, r *http.Request, id, key string) {
	var body api.JoinReveal
	if !decodeBody(w, r, &body) {
		return
	}
	nonce, err := hex.DecodeString(body.AgentNonce)
	if err != nil {
		nonce = nil
	}
	js := s.joins
	js.mu.Lock()
	j := js.reqs[key]
	if j == nil {
		js.mu.Unlock()
		writeError(w, http.StatusNotFound, api.CodeJoinUnknown, "unknown or expired join request; start again")
		return
	}
	if j.state != api.JoinCommitted {
		js.mu.Unlock()
		writeError(w, http.StatusConflict, api.CodeJoinState, "this join request was already revealed")
		return
	}
	if !join.CheckAgentCommit(j.agentCommit, nonce) {
		delete(js.reqs, key)
		j.signal()
		js.mu.Unlock()
		s.log.Warn("join request dropped: the revealed nonce does not match the commitment", "source", j.src, "hostname", j.req.Hostname)
		writeError(w, http.StatusBadRequest, api.CodeCommitMismatch, "agent nonce does not match the commitment; request dropped")
		return
	}
	code := join.Transcript{
		CertSHA256: s.certSHA, RequestID: id, NodeID: j.req.NodeID, Hostname: j.req.Hostname,
		RequestedName: j.req.RequestedName, OS: j.req.OS,
		AgentCommit: j.agentCommit, ServerCommit: j.serverCommit, AgentNonce: nonce, ServerNonce: j.serverNonce,
	}.Code()
	if js.pendingByCodeLocked(code) != nil {
		delete(js.reqs, key)
		j.signal()
		js.mu.Unlock()
		s.log.Info("join request dropped: its code equals another waiting request's; the agent starts again", "source", j.src)
		writeError(w, http.StatusConflict, api.CodeCodeCollision, "code already in use by another waiting request; start again")
		return
	}
	j.code, j.state = code, api.JoinPending
	nS := hex.EncodeToString(j.serverNonce)
	js.mu.Unlock()
	s.log.Info("join request waiting for approval (localdns pending / localdns approve <code>)",
		"code", join.FormatCode(code), "requested_name", j.req.RequestedName, "hostname", j.req.Hostname,
		"os", j.req.OS, "source", j.src)
	writeJSON(w, http.StatusOK, api.JoinRevealed{ServerNonce: nS})
}

// handleJoinStatus is GET /v1/join/status?wait=S: the decision, waiting
// up to S seconds (MaxJoinWait) while the request is pending.
func (s *Server) handleJoinStatus(w http.ResponseWriter, r *http.Request, _, key string) {
	var wait time.Duration
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, api.CodeBadRequest, "wait must be a number of seconds")
			return
		}
		wait = min(time.Duration(n)*time.Second, MaxJoinWait)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		js := s.joins
		js.mu.Lock()
		j := js.reqs[key]
		if j == nil || !js.now().Before(j.expires) {
			js.mu.Unlock()
			writeError(w, http.StatusNotFound, api.CodeJoinUnknown, "the join request expired; start again")
			return
		}
		st := api.JoinStatus{State: j.state, Expires: j.expires}
		first := false
		if j.state == api.JoinApproved {
			st.Register = j.result
			first, j.delivered = !j.delivered, true
		}
		changed := j.changed
		hostname := j.req.Hostname
		js.mu.Unlock()
		if st.State != api.JoinPending {
			if first {
				s.log.Info("node key handed to the approved node", "name", st.Register.Name, "hostname", hostname)
			}
			writeJSON(w, http.StatusOK, st)
			return
		}
		select {
		case <-changed:
			continue
		case <-timer.C:
		case <-s.done:
		case <-r.Context().Done():
			return
		}
		writeJSON(w, http.StatusOK, st)
		return
	}
}

// handleJoinCancel is DELETE /v1/join: the agent gives up (Ctrl-C).
func (s *Server) handleJoinCancel(w http.ResponseWriter, r *http.Request, _, key string) {
	js := s.joins
	js.mu.Lock()
	j := js.reqs[key]
	withdrawn := j != nil && j.undecided()
	if withdrawn {
		delete(js.reqs, key)
		j.signal()
	}
	js.mu.Unlock()
	if withdrawn {
		s.log.Info("join request withdrawn by the agent", "code", join.FormatCode(j.code), "hostname", j.req.Hostname, "source", j.src)
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- admin side ---

func (s *Server) handleListJoins(w http.ResponseWriter, r *http.Request) {
	js := s.joins
	js.mu.Lock()
	gone := js.expireLocked()
	var out []api.PendingJoin
	for _, j := range js.reqs {
		if j.state != api.JoinPending {
			continue
		}
		ip := j.req.IP
		if !ip.IsValid() {
			ip = j.src
		}
		out = append(out, api.PendingJoin{
			Code: j.code, RequestedName: j.req.RequestedName, Hostname: j.req.Hostname, OS: j.req.OS,
			Version: j.req.Version, IP: ip.Unmap(), Source: j.src, Created: j.created, Expires: j.expires,
			Existing: j.req.NodeID, // replaced below
		})
	}
	js.mu.Unlock()
	s.logExpired(gone)
	for i := range out {
		id := out[i].Existing
		out[i].Existing = ""
		if n, err := s.reg.Node(id); err == nil {
			out[i].Existing = n.Name
		}
	}
	slices.SortFunc(out, func(a, b api.PendingJoin) int { return a.Created.Compare(b.Created) })
	if out == nil {
		out = []api.PendingJoin{}
	}
	writeJSON(w, http.StatusOK, out)
}

// decidedByCodeLocked finds a decided request with code (for a clearer error).
func (js *joins) decidedByCodeLocked(code string) *joinReq {
	for _, j := range js.reqs {
		if j.code == code && !j.undecided() {
			return j
		}
	}
	return nil
}

func (s *Server) joinCodeOrError(w http.ResponseWriter, r *http.Request) (string, bool) {
	code, ok := join.NormalizeCode(r.PathValue("code"))
	if !ok {
		writeError(w, http.StatusBadRequest, api.CodeInvalid, "a code is 6 digits, e.g. 482913 or 482-913")
	}
	return code, ok
}

func (s *Server) noPendingCode(w http.ResponseWriter, code string) {
	if j := s.joins.decidedByCodeLocked(code); j != nil {
		writeError(w, http.StatusConflict, api.CodeJoinState, "the request with code "+join.FormatCode(code)+" was already "+j.state)
		return
	}
	writeError(w, http.StatusNotFound, api.CodeJoinUnknown, "no join request with code "+join.FormatCode(code)+
		" is waiting here. If a new machine shows this code, it is NOT talking to this main node: cancel it there")
}

func (s *Server) handleApproveJoin(w http.ResponseWriter, r *http.Request) {
	code, ok := s.joinCodeOrError(w, r)
	if !ok {
		return
	}
	var body api.ApproveRequest
	if r.ContentLength != 0 && !decodeBody(w, r, &body) {
		return
	}
	js := s.joins
	js.mu.Lock()
	defer js.mu.Unlock()
	j := js.pendingByCodeLocked(code)
	if j == nil {
		s.noPendingCode(w, code)
		return
	}
	name := j.req.RequestedName
	if body.Name != "" {
		name = body.Name
	}
	ip := j.req.IP
	if !ip.IsValid() {
		ip = j.src
	}
	key := token.New(token.Node, nil)
	n, v, err := s.reg.Register(registry.RegisterParams{
		NodeID: j.req.NodeID, Hostname: j.req.Hostname, RequestedName: name,
		IP: ip, OS: j.req.OS, Version: j.req.Version, KeyHash: key.Hash(),
		Local: s.isLocal(j.src),
	})
	if err != nil {
		s.writeRegistryError(w, err) // the request stays pending (e.g. a bad --name)
		return
	}
	warn := registry.Warning(&n)
	j.state = api.JoinApproved
	j.result = &api.RegisterResponse{
		NodeKey: key.String(), Name: n.Name, FQDN: n.Name + "." + s.cfg.Suffix, Preferred: n.Preferred,
		Warning: warn, HeartbeatS: int(s.cfg.Heartbeat / time.Second), MapVersion: v, Epoch: s.reg.Epoch(),
		MainNode: n.Self, IP: n.IP,
	}
	j.signal()
	js.eventLocked("approved", j, n.Name)
	s.log.Info("join request approved; node registered", "code", join.FormatCode(code), "id", n.ID, "name", n.Name,
		"ip", n.IP, "hostname", n.Hostname, "source", j.src, "warning", warn)
	info, err := s.reg.Node(n.ID)
	if err != nil {
		s.writeRegistryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ApproveResponse{Node: info, FQDN: j.result.FQDN, Warning: warn})
}

func (s *Server) handleDenyJoin(w http.ResponseWriter, r *http.Request) {
	code, ok := s.joinCodeOrError(w, r)
	if !ok {
		return
	}
	js := s.joins
	js.mu.Lock()
	defer js.mu.Unlock()
	j := js.pendingByCodeLocked(code)
	if j == nil {
		s.noPendingCode(w, code)
		return
	}
	j.state = api.JoinDenied
	j.signal()
	js.eventLocked("denied", j, "")
	s.log.Info("join request denied", "code", join.FormatCode(code), "hostname", j.req.Hostname, "source", j.src)
	w.WriteHeader(http.StatusNoContent)
}
