package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Responder is the main node's side: it answers discovery queries with the
// API address and identity. Malformed, foreign and excess packets are
// dropped without an answer.
type Responder struct {
	FP      string // certificate fingerprint, token.FormatFingerprint form
	Suffix  string
	Epoch   func() string
	Host    string // optional, for display
	APIPort uint16 // port of the HTTPS API (used with the auto-detected address)
	// Advertise, if valid, is handed out instead of the auto-detected address.
	Advertise netip.AddrPort
	// LocalAddrFor returns the local address used to reach remote (the
	// address agents should connect to). Default: UDP "connect" trick.
	LocalAddrFor func(remote netip.Addr) (netip.Addr, error)
	Limiter      *RateLimiter // nil = NewRateLimiter()
	Log          *slog.Logger

	stats Stats
	once  sync.Once
}

// Stats counts what the responder did.
type Stats struct {
	Received, Replied, Malformed, Ignored, Limited, Errors atomic.Uint64
}

// StatsSnapshot is a copy of Stats.
type StatsSnapshot struct {
	Received, Replied, Malformed, Ignored, Limited, Errors uint64
}

// Stats returns the counters.
func (r *Responder) Stats() StatsSnapshot {
	s := &r.stats
	return StatsSnapshot{s.Received.Load(), s.Replied.Load(), s.Malformed.Load(), s.Ignored.Load(), s.Limited.Load(), s.Errors.Load()}
}

func (r *Responder) init() { r.once.Do(r.setDefaults) }

func (r *Responder) setDefaults() {
	if len(r.Host) > 64 {
		r.Host = r.Host[:64]
	}
	if r.Limiter == nil {
		r.Limiter = NewRateLimiter()
	}
	if r.LocalAddrFor == nil {
		r.LocalAddrFor = LocalAddrFor
	}
	if r.Log == nil {
		r.Log = slog.New(slog.DiscardHandler)
	}
	if r.Epoch == nil {
		r.Epoch = func() string { return "" }
	}
}

// LocalAddrFor finds the local IPv4 address the OS would use to reach
// remote, by "connecting" a UDP socket (no packet is sent).
func LocalAddrFor(remote netip.Addr) (netip.Addr, error) {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(remote, DefaultPort)))
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

// Handle processes one packet from src and returns the reply to send, or
// nil to send nothing. It never returns more bytes than it was given.
func (r *Responder) Handle(pkt []byte, src netip.AddrPort) []byte {
	r.init()
	r.stats.Received.Add(1)
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	if src.Port() == 0 || !(usableUnicast(src.Addr()) || src.Addr().IsLoopback()) {
		r.stats.Ignored.Add(1)
		return nil
	}
	q, err := ParseQuery(pkt)
	if err != nil {
		if errors.Is(err, ErrType) {
			r.stats.Ignored.Add(1) // e.g. another server's reply seen on the wire
		} else {
			r.stats.Malformed.Add(1)
		}
		r.Log.Debug("discovery: dropped packet", "from", src, "len", len(pkt), "err", err)
		return nil
	}
	if !r.Limiter.Allow(src.Addr()) {
		r.stats.Limited.Add(1)
		r.Log.Debug("discovery: rate limited", "from", src)
		return nil
	}
	api := r.Advertise
	if !api.IsValid() {
		local, err := r.LocalAddrFor(src.Addr())
		if err != nil {
			r.stats.Errors.Add(1)
			r.Log.Debug("discovery: no local address towards sender", "from", src, "err", err)
			return nil
		}
		api = netip.AddrPortFrom(local, r.APIPort)
	}
	out, err := EncodeReply(Reply{
		Nonce: q.Nonce, API: api.String(), FP: r.FP, Suffix: r.Suffix,
		Epoch: r.Epoch(), Ver: []int{Version}, Host: r.Host,
	})
	if err == nil && len(out) > len(pkt) {
		// No amplification: a query must be padded to at least the reply size.
		err = fmt.Errorf("reply (%d bytes) larger than query (%d bytes)", len(out), len(pkt))
		r.stats.Ignored.Add(1)
		r.Log.Debug("discovery: query too small to answer", "from", src, "err", err)
		return nil
	}
	if err != nil {
		r.stats.Errors.Add(1)
		r.Log.Debug("discovery: encoding reply", "err", err)
		return nil
	}
	return out
}

// Serve answers queries on conn until ctx is cancelled (it closes conn).
// Transient read errors are retried; 50 in a row stop it.
func (r *Responder) Serve(ctx context.Context, conn net.PacketConn) error {
	r.init()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	buf := make([]byte, 2048) // larger than MaxPacket so oversized packets are seen as such
	fails := 0
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if fails++; fails >= 50 {
				return fmt.Errorf("discovery: %w", err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		fails = 0
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		reply := r.Handle(buf[:n], ua.AddrPort())
		if reply == nil {
			continue
		}
		if _, err := conn.WriteTo(reply, ua); err != nil {
			r.stats.Errors.Add(1)
			r.Log.Debug("discovery: sending reply", "to", ua, "err", err)
			continue
		}
		r.stats.Replied.Add(1)
		r.Log.Debug("discovery: answered", "to", ua)
	}
}
