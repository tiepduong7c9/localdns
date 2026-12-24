package dnsserver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tiepduong7c9/localdns/internal/agent"
)

// Options tunes a Server. Zero values get defaults.
type Options struct {
	Log         *slog.Logger
	MaxTCPConns int           // concurrent TCP connections, default 64
	TCPIdle     time.Duration // idle timeout per TCP connection, default 10s
}

// Server answers DNS queries for one agent.Source on a loopback address,
// over UDP and TCP on the same port.
type Server struct {
	src  agent.Source
	opts Options
	log  *slog.Logger
	addr string // bound address

	udp *net.UDPConn
	tcp *net.TCPListener

	up       atomic.Bool
	queries  atomic.Uint64
	answered atomic.Uint64
	nxdomain atomic.Uint64
	refused  atomic.Uint64
	errs     atomic.Uint64
	dropped  atomic.Uint64

	mu      sync.Mutex
	closed  bool
	conns   map[net.Conn]struct{}
	lastErr string
	connWG  sync.WaitGroup
}

var _ agent.DNSService = (*Server)(nil)

// Factory is the agent.DNSFactory used by `localdns agent`.
func Factory(log *slog.Logger) agent.DNSFactory {
	return func(listen string, src agent.Source) (agent.DNSService, error) {
		return Listen(listen, src, Options{Log: log})
	}
}

// Listen binds UDP and TCP on listen, which must be a loopback IP:port.
// Port 0 picks a free port that is free for both protocols (tests).
// Queries are answered once Serve runs.
func Listen(listen string, src agent.Source, opts Options) (*Server, error) {
	if err := agent.ValidateListen(listen); err != nil {
		return nil, fmt.Errorf("DNS responder: %w", err)
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.MaxTCPConns <= 0 {
		opts.MaxTCPConns = 64
	}
	if opts.TCPIdle <= 0 {
		opts.TCPIdle = 10 * time.Second
	}
	ap := netip.MustParseAddrPort(listen) // validated above
	s := &Server{src: src, opts: opts, log: opts.Log, conns: map[net.Conn]struct{}{}}
	var err error
	for try := 0; ; try++ {
		s.udp, s.tcp, err = bindBoth(ap)
		// With port 0 the TCP side can find the UDP port taken; try another.
		if err == nil || ap.Port() != 0 || try == 20 {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	s.addr = s.udp.LocalAddr().String()
	return s, nil
}

func bindBoth(ap netip.AddrPort) (*net.UDPConn, *net.TCPListener, error) {
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
	if err != nil {
		return nil, nil, bindError(ap, "udp", err)
	}
	port := u.LocalAddr().(*net.UDPAddr).Port
	t, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr(), uint16(port))))
	if err != nil {
		u.Close()
		return nil, nil, bindError(ap, "tcp", err)
	}
	return u, t, nil
}

// bindError turns a bind failure into a message that says what to do.
func bindError(ap netip.AddrPort, proto string, err error) error {
	msg := fmt.Sprintf("DNS responder: cannot listen on %s/%s: %v", ap, proto, err)
	switch {
	case errors.Is(err, os.ErrPermission) && ap.Port() < 1024:
		msg += fmt.Sprintf("; port %d is a privileged port: run the agent as root (the installed service does), "+
			"or set a port above 1023 with listen = \"%s:5335\" in agent.conf or -listen (OS integration then needs that port too)",
			ap.Port(), ap.Addr())
	case errors.Is(err, syscall.EADDRINUSE):
		msg += "; another program already uses this address (another localdns agent, dnsmasq, a local resolver, …): " +
			"stop it or choose a different listen address"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		msg += "; this loopback address does not exist on this machine (macOS only has 127.0.0.1 unless an alias is added): " +
			"use 127.0.0.1"
	}
	return errors.New(msg)
}

// Addr is the bound address (same port for UDP and TCP).
func (s *Server) Addr() string { return s.addr }

// Serve answers queries until ctx is cancelled or Close is called. A
// listener failure stops both protocols and is returned.
func (s *Server) Serve(ctx context.Context) error {
	s.up.Store(true)
	defer s.up.Store(false)
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	var wg sync.WaitGroup
	var udpErr, tcpErr error
	wg.Go(func() { udpErr = s.serveUDP() })
	wg.Go(func() { tcpErr = s.serveTCP() })
	wg.Wait()
	s.connWG.Wait()
	err := errors.Join(udpErr, tcpErr)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
	}
	return err
}

// Close stops the server. Safe to call more than once and concurrently.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.udp.Close()
	s.tcp.Close()
	for c := range s.conns {
		c.Close()
	}
	return nil
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// fail stops everything after a listener error; it returns nil if the
// error only came from Close.
func (s *Server) fail(proto string, err error) error {
	if s.isClosed() {
		return nil
	}
	s.Close()
	return fmt.Errorf("%s: %w", proto, err)
}

// Status implements agent.DNSService.
func (s *Server) Status() agent.DNSStatus {
	s.mu.Lock()
	e := s.lastErr
	s.mu.Unlock()
	return agent.DNSStatus{
		Listen: s.addr, Up: s.up.Load(), Error: e,
		Queries: s.queries.Load(), Answered: s.answered.Load(), NXDomain: s.nxdomain.Load(),
		Refused: s.refused.Load(), Errors: s.errs.Load(), Dropped: s.dropped.Load(),
	}
}

// handle answers one request (nil = no answer) and counts it. A panic in
// the message code must never take the agent down: it is logged and the
// request dropped.
func (s *Server) handle(req []byte, maxUDP int) (resp []byte) {
	s.queries.Add(1)
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("DNS responder: panic while answering a query (dropped)", "panic", r)
			s.dropped.Add(1)
			resp = nil
		}
	}()
	resp, out := respond(s.src.Snapshot(), req, maxUDP)
	switch out {
	case outAnswered:
		s.answered.Add(1)
	case outNXDomain:
		s.nxdomain.Add(1)
	case outRefused:
		s.refused.Add(1)
	case outError:
		s.errs.Add(1)
	default:
		s.dropped.Add(1)
	}
	return resp
}

func (s *Server) serveUDP() error {
	buf := make([]byte, 65535)
	failures := 0
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if s.isClosed() {
				return nil
			}
			// Transient errors (e.g. ICMP-induced) are retried; a socket
			// that keeps failing is broken.
			if failures++; failures > 50 {
				return s.fail("udp", err)
			}
			s.log.Debug("DNS responder: UDP read error", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		failures = 0
		if resp := s.handle(buf[:n], EDNSUDPSize); resp != nil {
			if _, err := s.udp.WriteToUDPAddrPort(resp, from); err != nil {
				s.log.Debug("DNS responder: UDP write error", "to", from, "err", err)
			}
		}
	}
}

func (s *Server) serveTCP() error {
	failures := 0
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			if s.isClosed() {
				return nil
			}
			// e.g. EMFILE: back off and keep going, like net/http.
			if failures++; failures > 50 {
				return s.fail("tcp", err)
			}
			s.log.Warn("DNS responder: TCP accept error", "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		failures = 0
		if !s.track(c) {
			c.Close()
			continue
		}
		s.connWG.Go(func() {
			defer s.untrack(c)
			s.serveConn(c)
		})
	}
}

// track registers a connection; false if closed or at the connection limit.
func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.conns) >= s.opts.MaxTCPConns {
		if !s.closed {
			s.dropped.Add(1)
		}
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	c.Close()
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// serveConn answers length-prefixed queries on one TCP connection (RFC 7766:
// several queries per connection, answered in order) until EOF, the idle
// timeout, or an unanswerable request.
func (s *Server) serveConn(c net.Conn) {
	var lenBuf [2]byte
	for {
		c.SetDeadline(time.Now().Add(s.opts.TCPIdle))
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 || n > MaxQuerySize {
			s.queries.Add(1)
			s.dropped.Add(1)
			return
		}
		req := make([]byte, n)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		resp := s.handle(req, 0)
		if resp == nil {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out, uint16(len(resp)))
		copy(out[2:], resp)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}
