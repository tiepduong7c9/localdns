package discovery

import (
	"net/netip"
	"sync"
	"time"
)

// RateLimiter limits replies per source IP and in total (token buckets), so
// the responder cannot be used to flood a spoofed victim or the LAN.
type RateLimiter struct {
	PerSourceRate  float64 // replies per second per source IP
	PerSourceBurst float64
	GlobalRate     float64 // replies per second in total
	GlobalBurst    float64
	MaxSources     int // tracked sources; beyond that new sources are refused until old ones expire
	Now            func() time.Time

	mu      sync.Mutex
	global  bucket
	sources map[netip.Addr]*bucket
	swept   time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter returns the default limits: 4 replies/s per source (burst
// 8: three tries reaching the server over two broadcast paths fit), 50/s in
// total (burst 100), at most 4096 tracked sources.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{PerSourceRate: 4, PerSourceBurst: 8, GlobalRate: 50, GlobalBurst: 100, MaxSources: 4096}
}

func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(burst, b.tokens+dt*rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// full reports whether a bucket has refilled completely (it can be forgotten).
func (b *bucket) full(now time.Time, rate, burst float64) bool {
	return b.tokens+now.Sub(b.last).Seconds()*rate >= burst
}

// Allow reports whether a reply to src may be sent now, and uses up a token.
func (l *RateLimiter) Allow(src netip.Addr) bool {
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sources == nil {
		l.sources = map[netip.Addr]*bucket{}
	}
	full := l.MaxSources > 0 && len(l.sources) >= l.MaxSources
	if d := now.Sub(l.swept); d > 10*time.Second || full && d > time.Second {
		l.sweep(now)
	}
	b := l.sources[src]
	if b == nil {
		if l.MaxSources > 0 && len(l.sources) >= l.MaxSources {
			return false
		}
		b = &bucket{}
		l.sources[src] = b
	}
	// Check the source first so one noisy source cannot drain the global budget.
	if !b.take(now, l.PerSourceRate, l.PerSourceBurst) {
		return false
	}
	return l.global.take(now, l.GlobalRate, l.GlobalBurst)
}

// sweep forgets sources whose bucket has refilled (they would start full anyway).
func (l *RateLimiter) sweep(now time.Time) {
	l.swept = now
	for ip, b := range l.sources {
		if b.full(now, l.PerSourceRate, l.PerSourceBurst) {
			delete(l.sources, ip)
		}
	}
}

// tracked returns the number of tracked sources (tests).
func (l *RateLimiter) tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sources)
}
