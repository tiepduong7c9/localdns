package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// Locator finds the main node by broadcast (an agent.Locator). A reply is
// only a hint: a server is accepted only if its fingerprint matches the join
// token's AND a pinned TLS connection to its API succeeds, so a forged
// reply or a rogue server cannot redirect the agent.
type Locator struct {
	FP     []byte // pinned certificate fingerprint (from the join token)
	Prober Prober
	// Verify connects to api over TLS pinned to fp; default VerifyTLS.
	Verify func(ctx context.Context, api string, fp []byte) error
	Linger time.Duration // keep listening after the first match, default 500ms
	Log    *slog.Logger
}

// VerifyTLS checks a candidate by calling GET /v1/health over TLS pinned to fp.
func VerifyTLS(ctx context.Context, api string, fp []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := client.New(api, fp, "").Health(ctx)
	if err != nil {
		return err
	}
	if !h.OK {
		return errors.New("health check returned ok=false")
	}
	return nil
}

// Candidate is a reply with the result of checking it.
type Candidate struct {
	Answer
	FPMatch  bool
	Verified bool
	Err      string // why it was not verified
}

// Result is what one Locate round saw.
type Result struct {
	Round      Round
	Candidates []Candidate // one per distinct API address, sorted by address
	Chosen     string      // API address, "" if none verified
}

// ErrNotFound means no main node with the right certificate answered.
var ErrNotFound = errors.New("main node not found")

func (l *Locator) log() *slog.Logger {
	if l.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l.Log
}

// Locate implements agent.Locator: one discovery round, verified.
func (l *Locator) Locate(ctx context.Context) (string, error) {
	res, err := l.Run(ctx)
	if err != nil {
		return "", err
	}
	return res.Chosen, nil
}

// Run performs one round and returns the details (also used by
// `localdns discover`). It returns an error wrapping ErrNotFound if no
// candidate verified.
func (l *Locator) Run(ctx context.Context) (Result, error) {
	want := token.FormatFingerprint(l.FP)
	linger := l.Linger
	if linger <= 0 {
		linger = 500 * time.Millisecond
	}
	verify := l.Verify
	if verify == nil {
		verify = VerifyTLS
	}
	p := l.Prober
	if p.Log == nil {
		p.Log = l.Log
	}
	var res Result
	round, err := p.Probe(ctx, func(a Answer) bool { return a.Reply.FP == want }, linger)
	res.Round = round
	if err != nil {
		return res, err
	}

	// One candidate per API address; prefer a fingerprint match if the same
	// address was announced twice with different fingerprints.
	byAPI := map[string]int{}
	for _, a := range round.Answers {
		c := Candidate{Answer: a, FPMatch: a.Reply.FP == want}
		if i, ok := byAPI[a.Reply.API]; ok {
			if c.FPMatch && !res.Candidates[i].FPMatch {
				res.Candidates[i] = c
			}
			continue
		}
		byAPI[a.Reply.API] = len(res.Candidates)
		res.Candidates = append(res.Candidates, c)
	}
	slices.SortFunc(res.Candidates, func(a, b Candidate) int {
		x, _ := netip.ParseAddrPort(a.Reply.API)
		y, _ := netip.ParseAddrPort(b.Reply.API)
		return x.Compare(y)
	})
	const maxVerify = 8
	tried := 0
	var verified []string
	for i := range res.Candidates {
		c := &res.Candidates[i]
		if !c.FPMatch {
			c.Err = "fingerprint " + c.Reply.FP + " does not match the join token"
			continue
		}
		if tried++; tried > maxVerify {
			c.Err = "not checked (too many candidates)"
			continue
		}
		if err := verify(ctx, c.Reply.API, l.FP); err != nil {
			c.Err = "TLS verification failed: " + err.Error()
			l.log().Warn("discovery: candidate failed verification", "api", c.Reply.API, "from", c.From, "err", err)
			continue
		}
		c.Verified = true
		verified = append(verified, c.Reply.API)
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if len(verified) == 0 {
		return res, notFound(res, p.defaults().Port)
	}
	res.Chosen = verified[0] // lowest address: deterministic
	if len(verified) > 1 {
		l.log().Warn("discovery: several main nodes with this certificate answered; using the lowest address",
			"chosen", res.Chosen, "all", strings.Join(verified, ", "))
	}
	l.log().Info("discovery: found main node", "api", res.Chosen, "answers", len(round.Answers))
	return res, nil
}

func notFound(res Result, port uint16) error {
	if len(res.Candidates) == 0 {
		where := fmt.Sprintf("%d targets", len(res.Round.Targets))
		if len(res.Round.SendErrs) > 0 {
			where += fmt.Sprintf(", %d send errors", len(res.Round.SendErrs))
		}
		return fmt.Errorf("%w: no answer to the broadcast (%s); is the server running with discovery on UDP %d, reachable on this LAN (Docker: host networking)?",
			ErrNotFound, where, port)
	}
	var parts []string
	for _, c := range res.Candidates {
		parts = append(parts, c.Reply.API+": "+c.Err)
	}
	return fmt.Errorf("%w: %d answer(s), none usable (%s)", ErrNotFound, len(res.Candidates), strings.Join(parts, "; "))
}
