package discovery

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"
)

// Prober runs discovery rounds: it sends a query to every target a few
// times and collects the replies that echo its nonce.
type Prober struct {
	Port uint16 // server discovery port, default DefaultPort
	// Targets, if set, replaces broadcasting (tests on loopback, where
	// broadcast is unreliable on macOS; `localdns discover --target`).
	Targets []netip.AddrPort
	// Interfaces lists the interfaces to broadcast on; default SystemInterfaces.
	Interfaces func() ([]Interface, error)
	// Listen opens the socket queries are sent from; default udp4 on an
	// ephemeral port (Go enables SO_BROADCAST on UDP sockets).
	Listen   func() (net.PacketConn, error)
	Tries    int           // sends per target, default 3
	Interval time.Duration // between tries, default 1s
	Wait     time.Duration // listen after the last try, default 1s
	Log      *slog.Logger
}

// Answer is one reply received in a round.
type Answer struct {
	From  netip.AddrPort // where the reply came from
	Reply Reply
	After time.Duration // since the round started
}

// Round is the result of one discovery round.
type Round struct {
	Targets  []Target
	Skipped  []string // interfaces not used, with the reason
	Answers  []Answer // unique by (source, api, fingerprint), in arrival order
	SendErrs []string // targets a query could not be sent to
	Dropped  int      // packets that were not valid replies to this round
}

func (p *Prober) defaults() Prober {
	q := *p
	if q.Port == 0 {
		q.Port = DefaultPort
	}
	if q.Interfaces == nil {
		q.Interfaces = SystemInterfaces
	}
	if q.Listen == nil {
		q.Listen = func() (net.PacketConn, error) { return net.ListenPacket("udp4", ":0") }
	}
	if q.Tries <= 0 {
		q.Tries = 3
	}
	if q.Interval <= 0 {
		q.Interval = time.Second
	}
	if q.Wait <= 0 {
		q.Wait = time.Second
	}
	if q.Log == nil {
		q.Log = slog.New(slog.DiscardHandler)
	}
	return q
}

// Probe runs one round. If accept is non-nil, the round ends linger after
// the first answer accept approves (instead of waiting out every try).
func (p *Prober) Probe(ctx context.Context, accept func(Answer) bool, linger time.Duration) (Round, error) {
	o := p.defaults()
	var r Round
	if len(o.Targets) > 0 {
		for _, t := range o.Targets {
			r.Targets = append(r.Targets, Target{Addr: t})
		}
	} else {
		ifs, err := o.Interfaces()
		if err != nil {
			return r, fmt.Errorf("listing interfaces: %w", err)
		}
		r.Targets, r.Skipped = BroadcastTargets(ifs, o.Port)
	}

	nb := make([]byte, nonceLen)
	rand.Read(nb)
	nonce := NewNonce(nb)
	query, err := EncodeQuery(Query{Nonce: nonce})
	if err != nil {
		return r, err
	}
	conn, err := o.Listen()
	if err != nil {
		return r, fmt.Errorf("opening discovery socket: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	start := time.Now()
	deadline := start.Add(time.Duration(o.Tries-1)*o.Interval + o.Wait)
	nextSend, sent := start, 0
	sendErrs := map[string]bool{}
	seen := map[string]bool{}
	buf := make([]byte, 2048)
	for {
		now := time.Now()
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		if sent < o.Tries && !now.Before(nextSend) {
			okAny := false
			for _, t := range r.Targets {
				if _, err := conn.WriteTo(query, net.UDPAddrFromAddrPort(t.Addr)); err != nil {
					k := t.Addr.String() + ": " + err.Error()
					if !sendErrs[k] {
						sendErrs[k] = true
						r.SendErrs = append(r.SendErrs, k)
						o.Log.Debug("discovery: send failed", "to", t.Addr, "via", t.Via, "err", err)
					}
					continue
				}
				okAny = true
			}
			if !okAny && sent == 0 {
				return r, fmt.Errorf("could not send a discovery query to any target (%d targets)", len(r.Targets))
			}
			sent++
			nextSend = start.Add(time.Duration(sent) * o.Interval)
		}
		if !now.Before(deadline) {
			return r, nil
		}
		wake := deadline
		if sent < o.Tries && nextSend.Before(wake) {
			wake = nextSend
		}
		// Short reads: a cancellation that lands between the ctx check above
		// and this SetReadDeadline is still noticed quickly.
		if limit := now.Add(200 * time.Millisecond); limit.Before(wake) {
			wake = limit
		}
		conn.SetReadDeadline(wake)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) || isTimeout(err) {
				continue
			}
			if ctx.Err() != nil {
				return r, ctx.Err()
			}
			return r, fmt.Errorf("reading replies: %w", err)
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		rep, err := ParseReply(buf[:n])
		if err != nil || rep.Nonce != nonce {
			r.Dropped++ // our own broadcast looped back, a stale reply, or garbage
			continue
		}
		src := netip.AddrPortFrom(ua.AddrPort().Addr().Unmap(), ua.AddrPort().Port())
		key := src.String() + "|" + rep.API + "|" + rep.FP
		if seen[key] {
			continue
		}
		seen[key] = true
		a := Answer{From: src, Reply: rep, After: time.Since(start)}
		r.Answers = append(r.Answers, a)
		o.Log.Debug("discovery: answer", "from", src, "api", rep.API, "fp", rep.FP)
		if accept != nil && accept(a) {
			if d := time.Now().Add(linger); d.Before(deadline) {
				deadline = d
			}
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
