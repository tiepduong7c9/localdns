package server

import (
	"sync"
	"time"
)

// limiter blocks a source IP after too many failed authentications within
// a window. Successful requests don't count.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	m      map[string]*failures
}

type failures struct {
	n     int
	start time.Time
}

func newLimiter(max int, window time.Duration, now func() time.Time) *limiter {
	return &limiter{max: max, window: window, now: now, m: map[string]*failures{}}
}

// blocked reports whether ip has used up its failures for this window.
func (l *limiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.m[ip]
	if f == nil {
		return false
	}
	if l.now().Sub(f.start) > l.window {
		delete(l.m, ip)
		return false
	}
	return f.n >= l.max
}

// fail records a failed authentication from ip.
func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	f := l.m[ip]
	if f == nil || now.Sub(f.start) > l.window {
		f = &failures{start: now}
		l.m[ip] = f
	}
	f.n++
}

// cleanup drops old entries.
func (l *limiter) cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for ip, f := range l.m {
		if now.Sub(f.start) > l.window {
			delete(l.m, ip)
		}
	}
}
