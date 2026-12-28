package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/netutil"
	"github.com/tiepduong7c9/localdns/internal/registry"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// MaxWait caps the long-poll wait of GET /v1/map.
const MaxWait = 90 * time.Second

const maxBody = 64 << 10

// Handler returns the API handler (without TLS; Serve adds it).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.handleHealth)
	mux.HandleFunc("POST /v1/register", s.handleRegister)
	mux.HandleFunc("POST /v1/heartbeat", s.nodeAuth(s.handleHeartbeat))
	mux.HandleFunc("GET /v1/map", s.nodeAuth(s.handleMap))
	mux.HandleFunc("DELETE /v1/nodes/self", s.nodeAuth(s.handleDeregister))

	// Join by approval (DESIGN.md §12): no auth, rate-limited; after the
	// first step the request ID is the bearer token.
	mux.HandleFunc("POST /v1/join", s.handleJoinStart)
	mux.HandleFunc("POST /v1/join/reveal", s.joinAuth(s.handleJoinReveal))
	mux.HandleFunc("GET /v1/join/status", s.joinAuth(s.handleJoinStatus))
	mux.HandleFunc("DELETE /v1/join", s.joinAuth(s.handleJoinCancel))

	mux.HandleFunc("GET /v1/admin/status", s.adminAuth(s.handleStatus))
	mux.HandleFunc("GET /v1/admin/nodes", s.adminAuth(s.handleListNodes))
	mux.HandleFunc("PATCH /v1/admin/nodes/{id}", s.adminAuth(s.handleRenameNode))
	mux.HandleFunc("DELETE /v1/admin/nodes/{id}", s.adminAuth(s.handleDeleteNode))
	mux.HandleFunc("GET /v1/admin/names", s.adminAuth(s.handleListNames))
	mux.HandleFunc("PUT /v1/admin/names/{name}", s.adminAuth(s.handlePutName))
	mux.HandleFunc("DELETE /v1/admin/names/{name}", s.adminAuth(s.handleDeleteName))
	mux.HandleFunc("GET /v1/admin/join-token", s.adminAuth(s.handleGetJoinToken))
	mux.HandleFunc("POST /v1/admin/join-token", s.adminAuth(s.handleRotateJoinToken))
	mux.HandleFunc("GET /v1/admin/joins", s.adminAuth(s.handleListJoins))
	mux.HandleFunc("POST /v1/admin/joins/{code}/approve", s.adminAuth(s.handleApproveJoin))
	mux.HandleFunc("POST /v1/admin/joins/{code}/deny", s.adminAuth(s.handleDenyJoin))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, api.CodeNotFound, "no such endpoint")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, api.Error{Error: msg, Code: code})
}

// writeRegistryError maps registry errors to HTTP responses.
func (s *Server) writeRegistryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, registry.ErrInvalid):
		writeError(w, http.StatusBadRequest, api.CodeInvalid, err.Error())
	case errors.Is(err, registry.ErrConflict):
		writeError(w, http.StatusConflict, api.CodeNameConflict, err.Error())
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, api.CodeNotFound, "not found")
	default:
		s.log.Error("internal error", "err", err)
		writeError(w, http.StatusInternalServerError, api.CodeInternal, "internal error")
	}
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, api.CodeBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func remoteIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// checkToken verifies a join or admin token in constant time (on hashes).
func (s *Server) checkToken(r *http.Request, prefix string) bool {
	t, err := token.Parse(bearer(r), prefix)
	if err != nil {
		return false
	}
	s.mu.Lock()
	want := s.adminHash
	if prefix == token.Join {
		want = s.joinHash
	}
	s.mu.Unlock()
	return token.HashEqual(t.Hash(), want)
}

// rateLimited writes 429 if the client has too many failed auth attempts.
func (s *Server) rateLimited(w http.ResponseWriter, r *http.Request) bool {
	if s.lim.blocked(remoteIP(r).String()) {
		writeError(w, http.StatusTooManyRequests, api.CodeRateLimited, "too many failed authentication attempts; try again later")
		return true
	}
	return false
}

func (s *Server) authFailed(w http.ResponseWriter, r *http.Request, code, msg string) {
	ip := remoteIP(r).String()
	s.lim.fail(ip)
	s.log.Info("authentication failed", "remote", ip, "path", r.URL.Path)
	writeError(w, http.StatusUnauthorized, code, msg)
}

func (s *Server) adminAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.rateLimited(w, r) {
			return
		}
		if !s.checkToken(r, token.Admin) {
			s.authFailed(w, r, api.CodeUnauthorized, "admin token required")
			return
		}
		h(w, r)
	}
}

type nodeHandler func(w http.ResponseWriter, r *http.Request, nodeID string)

func (s *Server) nodeAuth(h nodeHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.rateLimited(w, r) {
			return
		}
		t, err := token.Parse(bearer(r), token.Node)
		var id string
		ok := err == nil
		if ok {
			id, ok = s.reg.Authenticate(t.Hash())
		}
		if !ok {
			s.authFailed(w, r, api.CodeUnknownNode, "unknown node key; register again")
			return
		}
		h(w, r, id)
	}
}

// --- node endpoints ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, api.Health{OK: true, Version: s.version, Epoch: s.reg.Epoch()})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.rateLimited(w, r) {
		return
	}
	if !s.checkToken(r, token.Join) {
		s.authFailed(w, r, api.CodeUnauthorized, "valid join token required")
		return
	}
	var req api.RegisterRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if !req.IP.IsValid() {
		req.IP = remoteIP(r)
	}
	key := token.New(token.Node, nil)
	n, v, err := s.reg.Register(registry.RegisterParams{
		NodeID: req.NodeID, Hostname: req.Hostname, RequestedName: req.RequestedName,
		IP: req.IP, OS: req.OS, Version: req.Version, KeyHash: key.Hash(),
		Local: s.isLocal(remoteIP(r)),
	})
	if err != nil {
		s.writeRegistryError(w, err)
		return
	}
	warn := registry.Warning(&n)
	if n.Self {
		s.log.Info("agent on this machine linked to the main node's own record", "id", n.ID, "name", n.Name, "ip", n.IP)
	} else {
		s.log.Info("node registered", "id", n.ID, "name", n.Name, "ip", n.IP, "hostname", n.Hostname, "warning", warn)
	}
	writeJSON(w, http.StatusOK, api.RegisterResponse{
		NodeKey: key.String(), Name: n.Name, FQDN: n.Name + "." + s.cfg.Suffix, Preferred: n.Preferred,
		Warning: warn, HeartbeatS: int(s.cfg.Heartbeat / time.Second), MapVersion: v, Epoch: s.reg.Epoch(),
		MainNode: n.Self, IP: n.IP,
	})
}

// isLocal reports whether a client address belongs to this machine
// (loopback or one of its interface addresses): an agent running next to
// the server. A peer elsewhere cannot complete a TCP handshake with such a
// source address, and the join token is required anyway.
func (s *Server) isLocal(ip netip.Addr) bool {
	if ip.IsLoopback() {
		return true
	}
	ifs, err := s.localAddrs()
	if err != nil {
		return false
	}
	return netutil.IsLocal(ip, ifs)
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, id string) {
	var req api.HeartbeatRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if !req.IP.IsValid() {
		req.IP = remoteIP(r)
	}
	n, v, err := s.reg.Heartbeat(id, req.IP, req.Hostname)
	if errors.Is(err, registry.ErrNotFound) { // deleted since authentication
		writeError(w, http.StatusUnauthorized, api.CodeUnknownNode, "unknown node key; register again")
		return
	}
	if err != nil {
		s.writeRegistryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.HeartbeatResponse{Name: n.Name, Warning: registry.Warning(&n), MapVersion: v,
		Epoch: s.reg.Epoch(), MainNode: n.Self, IP: n.IP})
}

// handleMap serves GET /v1/map?since=N&epoch=E&wait=S. It returns the map at
// once if it is newer than (E, N); otherwise it waits up to S seconds for a
// change and returns 304 Not Modified if none happens.
func (s *Server) handleMap(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	since := int64(-1)
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, api.CodeBadRequest, "since must be an integer")
			return
		}
		since = n
	}
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, api.CodeBadRequest, "wait must be a number of seconds")
			return
		}
		wait = min(time.Duration(n)*time.Second, MaxWait)
	}
	epoch := q.Get("epoch")
	if epoch == "" {
		since = -1 // no epoch known yet: always send the map
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		m, changed := s.reg.Watch(epoch, since)
		if m != nil {
			writeJSON(w, http.StatusOK, m)
			return
		}
		select {
		case <-changed:
		case <-timer.C:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-s.done:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleDeregister(w http.ResponseWriter, r *http.Request, id string) {
	self := false
	if n, err := s.reg.Node(id); err == nil {
		self = n.Self
	}
	if err := s.reg.Deregister(id); err != nil {
		s.writeRegistryError(w, err)
		return
	}
	if self {
		s.log.Info("agent on this machine unlinked from the main node's own record (the name stays)", "id", id)
	} else {
		s.log.Info("node deregistered", "id", id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- admin endpoints ---

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	nodes := s.reg.Nodes()
	m := s.reg.Map()
	st := api.Status{
		Version: s.version, Epoch: m.Epoch, MapVersion: m.Version, Suffix: m.Suffix,
		Fingerprint: token.FormatFingerprint(s.fp), Started: s.started,
		Nodes: len(nodes), Names: len(s.reg.Names()), Discovery: s.discoveryStatus(),
		Joins: s.joinsStatus(),
	}
	for _, n := range nodes {
		if n.Online {
			st.Online++
		}
		if n.Warning != "" {
			st.Warnings = append(st.Warnings, n.Warning)
		}
		if n.Self {
			st.Self = &api.SelfStatus{Name: n.Name, IP: n.IP, Agent: n.Agent}
		}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.reg.Nodes())
}

func (s *Server) handleRenameNode(w http.ResponseWriter, r *http.Request) {
	var req api.RenameNodeRequest
	if !decodeBody(w, r, &req) {
		return
	}
	n, err := s.reg.RenameNode(r.PathValue("id"), req.Name)
	if err != nil {
		s.writeRegistryError(w, err)
		return
	}
	s.log.Info("node renamed", "id", n.ID, "name", n.Name)
	writeJSON(w, http.StatusOK, n)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	if err := s.reg.DeleteNode(r.PathValue("id")); err != nil {
		s.writeRegistryError(w, err)
		return
	}
	s.log.Info("node removed", "ref", r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListNames(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.reg.Names())
}

func (s *Server) handlePutName(w http.ResponseWriter, r *http.Request) {
	var req api.PutNameRequest
	if !decodeBody(w, r, &req) {
		return
	}
	force, _ := strconv.ParseBool(r.URL.Query().Get("force"))
	res, err := s.reg.PutName(r.PathValue("name"), req.IP, req.Comment, force)
	if err != nil {
		s.writeRegistryError(w, err)
		return
	}
	s.log.Info("name set", "name", res.Name.Name, "ip", res.Name.IP, "created", res.Created)
	if res.Renamed != nil {
		s.log.Info("node renamed to make room for manual name", "id", res.Renamed.ID, "name", res.Renamed.Name)
	}
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, api.PutNameResponse{Name: res.Name, Created: res.Created, Renamed: res.Renamed})
}

func (s *Server) handleDeleteName(w http.ResponseWriter, r *http.Request) {
	if err := s.reg.DeleteName(r.PathValue("name")); err != nil {
		s.writeRegistryError(w, err)
		return
	}
	s.log.Info("name removed", "name", r.PathValue("name"))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetJoinToken(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, api.JoinToken{JoinToken: s.JoinToken()})
}

func (s *Server) handleRotateJoinToken(w http.ResponseWriter, r *http.Request) {
	t, err := s.RotateJoinToken()
	if err != nil {
		s.writeRegistryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.JoinToken{JoinToken: t})
}
