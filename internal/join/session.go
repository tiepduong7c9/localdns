package join

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// Request describes the node that asks to join.
type Request struct {
	NodeID   string // the agent's node ID (agent.json)
	Hostname string
	Name     string // requested name; empty = from the hostname
	OS       string
	Version  string
	IP       netip.Addr // LAN IPv4 to register; invalid = the request's source address
}

// Errors of the agent side.
var (
	ErrDenied       = errors.New("the admin denied this join request on the main node")
	ErrExpired      = errors.New("the join request expired before it was approved (10 minutes); start again")
	ErrServerCommit = errors.New("the main node's nonce does not match its commitment: this is not a genuine localdns main node, or something in between changed the exchange; nothing was trusted")
)

// PollWait is the long-poll wait of one status request.
var PollWait = 30 * time.Second

// Session is one join request, from the agent's side. The TLS certificate
// seen on the first connection is enforced for every later request.
type Session struct {
	c       *client.Client // bearer: request ID
	server  string
	code    string
	pin     []byte // token.Fingerprint of the certificate
	expires time.Time
}

// Code is the 6-digit code to show ("482913"; FormatCode adds the dash).
func (s *Session) Code() string { return s.code }

// Pin is the fingerprint of the main node's certificate (16 bytes, like
// in tokens). Trust it only after an admin approved the request.
func (s *Session) Pin() []byte { return s.pin }

// Expires is when the main node drops the request.
func (s *Session) Expires() time.Time { return s.expires }

// Server is the main node address the session talks to.
func (s *Session) Server() string { return s.server }

// Start sends the join request to server ("host[:port]") and runs the
// commit / reveal exchange. On success the main node lists the request
// with the same code as Session.Code, unless something in between
// answered (then the codes differ).
func Start(ctx context.Context, server string, req Request) (*Session, error) {
	for attempt := 0; ; attempt++ {
		s, err := start(ctx, server, req)
		var ce *client.Error
		if errors.As(err, &ce) && ce.Code == api.CodeCodeCollision && attempt < 3 {
			continue // the code was taken by another waiting request: fresh nonces
		}
		return s, err
	}
}

func start(ctx context.Context, server string, req Request) (*Session, error) {
	tofu := &certs.TOFU{}
	c := client.NewTLS(server, tofu.Config(), "")
	nA := NewNonce()
	cA := AgentCommit(nA)
	jr := api.JoinRequest{
		NodeID: req.NodeID, Hostname: req.Hostname, RequestedName: req.Name,
		OS: req.OS, Version: req.Version, AgentCommit: hex.EncodeToString(cA),
	}
	if req.IP.IsValid() {
		jr.IP = req.IP
	}
	st, err := c.JoinStart(ctx, jr)
	if err != nil {
		return nil, err
	}
	cS, err := hex.DecodeString(st.ServerCommit)
	if err != nil || len(cS) != 32 || st.RequestID == "" {
		return nil, errors.New("malformed answer from the main node")
	}
	der := tofu.Cert()
	if der == nil {
		return nil, errors.New("no server certificate recorded")
	}
	c = c.WithToken(st.RequestID)
	// Revealed only now: the server committed to its nonce before seeing ours.
	rv, err := c.JoinReveal(ctx, api.JoinReveal{AgentNonce: hex.EncodeToString(nA)})
	if err != nil {
		return nil, err
	}
	nS, err := hex.DecodeString(rv.ServerNonce)
	if err != nil || !CheckServerCommit(cS, nS) {
		return nil, ErrServerCommit
	}
	code := Transcript{
		CertSHA256: CertSHA256(der), RequestID: st.RequestID, NodeID: jr.NodeID, Hostname: jr.Hostname,
		RequestedName: jr.RequestedName, OS: jr.OS,
		AgentCommit: cA, ServerCommit: cS, AgentNonce: nA, ServerNonce: nS,
	}.Code()
	return &Session{c: c, server: server, code: code, pin: token.Fingerprint(der), expires: st.Expires}, nil
}

// Wait polls until the admin decides: the registration (node key, name)
// when approved, ErrDenied, ErrExpired, or ctx's error. Network errors are
// retried until the request expires.
func (s *Session) Wait(ctx context.Context) (api.RegisterResponse, error) {
	pause := time.Second
	for {
		pctx, cancel := context.WithTimeout(ctx, PollWait+15*time.Second)
		st, err := s.c.JoinStatus(pctx, PollWait)
		cancel()
		if ctx.Err() != nil {
			return api.RegisterResponse{}, ctx.Err()
		}
		if err != nil {
			var ce *client.Error
			if errors.As(err, &ce) && ce.Code == api.CodeJoinUnknown {
				return api.RegisterResponse{}, ErrExpired
			}
			if !s.expires.IsZero() && time.Now().After(s.expires) {
				return api.RegisterResponse{}, ErrExpired
			}
			select {
			case <-ctx.Done():
				return api.RegisterResponse{}, ctx.Err()
			case <-time.After(pause):
			}
			pause = min(pause*2, 10*time.Second)
			continue
		}
		pause = time.Second
		switch st.State {
		case api.JoinApproved:
			if st.Register == nil || st.Register.NodeKey == "" {
				return api.RegisterResponse{}, errors.New("approved, but the main node sent no node key")
			}
			if _, err := token.Parse(st.Register.NodeKey, token.Node); err != nil {
				return api.RegisterResponse{}, fmt.Errorf("approved, but the node key is malformed: %w", err)
			}
			return *st.Register, nil
		case api.JoinDenied:
			return api.RegisterResponse{}, ErrDenied
		case api.JoinPending:
		default:
			return api.RegisterResponse{}, fmt.Errorf("unexpected join state %q", st.State)
		}
	}
}

// Discard deregisters the node an approval created, with its node key, over
// the session's connection (the user did not confirm the approval).
func (s *Session) Discard(ctx context.Context, nodeKey string) error {
	return s.c.WithToken(nodeKey).Deregister(ctx)
}

// Cancel withdraws the request (best effort; Ctrl-C).
func (s *Session) Cancel(ctx context.Context) error { return s.c.JoinCancel(ctx) }

// Discover runs one discovery round without a pinned fingerprint and
// returns the one main node that answered. It is only a hint: the code
// authenticates the main node. Several main nodes (different
// certificates) are an error, so the user picks one with --server.
func Discover(ctx context.Context, p discovery.Prober) (discovery.Answer, error) {
	round, err := p.Probe(ctx, func(discovery.Answer) bool { return true }, 500*time.Millisecond)
	if err != nil {
		return discovery.Answer{}, err
	}
	if len(round.Answers) == 0 {
		return discovery.Answer{}, fmt.Errorf("%w: no answer to the broadcast; enter the main node's address (--server), or see `localdns discover`", discovery.ErrNotFound)
	}
	answers := slices.Clone(round.Answers)
	slices.SortFunc(answers, func(a, b discovery.Answer) int {
		x, _ := netip.ParseAddrPort(a.Reply.API)
		y, _ := netip.ParseAddrPort(b.Reply.API)
		return x.Compare(y)
	})
	fps := map[string][]string{}
	for _, a := range answers {
		fps[a.Reply.FP] = append(fps[a.Reply.FP], a.Reply.API)
	}
	if len(fps) > 1 {
		var parts []string
		for fp, apis := range fps {
			parts = append(parts, strings.Join(apis, ", ")+" (fingerprint "+fp+")")
		}
		slices.Sort(parts)
		return discovery.Answer{}, fmt.Errorf("several main nodes answered: %s; choose yours with --server", strings.Join(parts, "; "))
	}
	return answers[0], nil
}
