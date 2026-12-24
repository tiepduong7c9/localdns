// Package server is the main node: registry + HTTPS API (DESIGN.md §4, §5).
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	apipkg "github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/fsutil"
	"github.com/tiepduong7c9/localdns/internal/registry"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// Files in the data dir.
const (
	StateFile      = "state.json"
	JoinTokenFile  = "join.token"
	AdminTokenFile = "admin.token"
)

// Server is a running (or ready to run) main node.
type Server struct {
	cfg     Config
	version string
	log     *slog.Logger
	reg     *registry.Registry
	cert    tls.Certificate
	fp      []byte
	started time.Time
	lim     *limiter

	mu        sync.Mutex
	joinTok   token.Token
	joinHash  [32]byte
	adminTok  token.Token
	adminHash [32]byte
	disc      *discovery.Responder // nil until ServeDiscovery runs
	discAddr  string

	done     chan struct{} // closed on shutdown; ends long-polls
	doneOnce sync.Once
}

// New prepares the data dir (creating the certificate, tokens and state on
// first start), opens the registry and registers the main node itself if
// configured. It does not listen yet.
func New(cfg Config, version string, log *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{
		cfg:     cfg,
		version: version,
		log:     log,
		started: time.Now(),
		lim:     newLimiter(10, time.Minute, time.Now),
		done:    make(chan struct{}),
	}
	var err error
	if s.cert, s.fp, err = certs.LoadOrCreate(cfg.DataDir); err != nil {
		return nil, err
	}
	if s.joinTok, err = s.loadOrCreateToken(JoinTokenFile, token.Join); err != nil {
		return nil, err
	}
	if s.adminTok, err = s.loadOrCreateToken(AdminTokenFile, token.Admin); err != nil {
		return nil, err
	}
	s.joinHash, s.adminHash = s.joinTok.Hash(), s.adminTok.Hash()

	s.reg, err = registry.Open(registry.Options{
		Path:         filepath.Join(cfg.DataDir, StateFile),
		Suffix:       cfg.Suffix,
		Expiry:       cfg.NodeExpiry,
		OfflineAfter: 3 * cfg.Heartbeat,
	})
	if err != nil {
		return nil, err
	}
	if cfg.RegisterSelf {
		s.registerSelf()
	} else if err := s.reg.RemoveSelf(); err != nil {
		return nil, err
	}
	return s, nil
}

// loadOrCreateToken reads a token file, creating it on first start. If the
// certificate changed, the token keeps its secret and gets the new fingerprint.
func (s *Server) loadOrCreateToken(file, prefix string) (token.Token, error) {
	path := filepath.Join(s.cfg.DataDir, file)
	t, err := ReadTokenFile(path, prefix)
	switch {
	case errors.Is(err, os.ErrNotExist):
		t = token.New(prefix, s.fp)
	case err != nil:
		return token.Token{}, err
	case bytes.Equal(t.Fingerprint, s.fp):
		return t, nil
	default:
		s.log.Warn("certificate changed; updating fingerprint in token file (hand out the new token)", "file", path)
		t.Fingerprint = s.fp
	}
	return t, writeTokenFile(path, t)
}

// ReadTokenFile reads a token written by the server (join.token, admin.token).
func ReadTokenFile(path, prefix string) (token.Token, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return token.Token{}, err
	}
	t, err := token.Parse(string(data), prefix)
	if err != nil {
		return token.Token{}, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

func writeTokenFile(path string, t token.Token) error {
	return fsutil.WriteFileAtomic(path, []byte(t.String()+"\n"), 0o600)
}

// registerSelf gives the main node its own name (register_self = true).
// Failure is logged, not fatal: the API still works.
func (s *Server) registerSelf() {
	ip, err := s.selfIP()
	if err != nil {
		s.log.Warn("register_self: cannot determine own LAN IP; set self_ip", "err", err)
		return
	}
	host, _ := os.Hostname()
	n, err := s.reg.EnsureSelf(registry.SelfParams{Hostname: host, RequestedName: s.cfg.SelfName,
		IP: ip, OS: runtime.GOOS, Version: s.version})
	if err != nil {
		s.log.Warn("register_self failed", "err", err)
		return
	}
	s.log.Info("main node registered itself", "name", n.Name+"."+s.cfg.Suffix, "ip", n.IP)
}

func (s *Server) selfIP() (netip.Addr, error) {
	if s.cfg.SelfIP != "" {
		return netip.ParseAddr(s.cfg.SelfIP)
	}
	if ap, err := s.cfg.advertise(apipkg.DefaultPort); err == nil && ap.IsValid() {
		return ap.Addr(), nil
	}
	return detectLANIP()
}

// detectLANIP returns the first private IPv4 address on an up, non-loopback
// interface, skipping typical container/VPN bridges.
func detectLANIP() (netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, err
	}
	skip := []string{"docker", "br-", "veth", "virbr", "tun", "tap", "utun", "tailscale", "wg", "lxc", "cni", "flannel"}
	var fallback netip.Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		skipped := false
		for _, p := range skip {
			if strings.HasPrefix(ifc.Name, p) {
				skipped = true
			}
		}
		if skipped {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr().Unmap()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.IsPrivate() {
				return ip, nil
			}
			if !fallback.IsValid() {
				fallback = ip
			}
		}
	}
	if fallback.IsValid() {
		return fallback, nil
	}
	return netip.Addr{}, errors.New("no IPv4 address found")
}

// JoinToken returns the current join token.
func (s *Server) JoinToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.joinTok.String()
}

// AdminToken returns the admin token.
func (s *Server) AdminToken() string { return s.adminTok.String() }

// Fingerprint returns the certificate fingerprint pinned by clients.
func (s *Server) Fingerprint() []byte { return bytes.Clone(s.fp) }

// Registry returns the server's registry.
func (s *Server) Registry() *registry.Registry { return s.reg }

// RotateJoinToken creates a new join token. Existing node keys keep working.
func (s *Server) RotateJoinToken() (string, error) {
	t := token.New(token.Join, s.fp)
	if err := writeTokenFile(filepath.Join(s.cfg.DataDir, JoinTokenFile), t); err != nil {
		return "", err
	}
	s.mu.Lock()
	s.joinTok, s.joinHash = t, t.Hash()
	s.mu.Unlock()
	s.log.Info("join token rotated")
	return t.String(), nil
}

// TLSConfig returns the server TLS config.
func (s *Server) TLSConfig() *tls.Config { return certs.ServerConfig(s.cert) }

// ListenAndServe listens on cfg.Listen (HTTPS API) and, unless disabled,
// cfg.Discovery (UDP discovery responder), and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	if s.cfg.Discovery != "" {
		// udp4 on the wildcard address (":7054" = 0.0.0.0:7054) receives
		// limited and directed broadcasts; on Docker this needs host networking.
		pc, err := net.ListenPacket("udp4", s.cfg.Discovery)
		if err != nil {
			ln.Close()
			return fmt.Errorf("discovery: %w (set discovery = \"\" in server.conf to disable it)", err)
		}
		dctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := s.ServeDiscovery(dctx, pc, uint16(ln.Addr().(*net.TCPAddr).Port)); err != nil {
				s.log.Error("discovery responder stopped; agents without a configured server cannot find this node", "err", err)
			}
		}()
		defer func() { cancel(); <-done }()
	}
	return s.Serve(ctx, ln)
}

// ServeDiscovery answers discovery queries on pc until ctx is cancelled
// (DESIGN.md §7). apiPort is the HTTPS API port handed out with the
// auto-detected address.
func (s *Server) ServeDiscovery(ctx context.Context, pc net.PacketConn, apiPort uint16) error {
	adv, _ := s.cfg.advertise(apiPort) // validated in New
	host, _ := os.Hostname()
	r := &discovery.Responder{
		FP: token.FormatFingerprint(s.fp), Suffix: s.cfg.Suffix, Epoch: s.reg.Epoch, Host: host,
		APIPort: apiPort, Advertise: adv, Log: s.log,
	}
	s.mu.Lock()
	s.disc, s.discAddr = r, pc.LocalAddr().String()
	s.mu.Unlock()
	api := "auto (the address facing each agent) :" + strconv.Itoa(int(apiPort))
	if adv.IsValid() {
		api = adv.String()
	}
	s.log.Info("discovery responder listening", "addr", pc.LocalAddr().String(), "advertise", api)
	return r.Serve(ctx, pc)
}

// discoveryStatus returns the responder's address and counters (nil if off).
func (s *Server) discoveryStatus() *apipkg.DiscoveryStatus {
	s.mu.Lock()
	r, addr := s.disc, s.discAddr
	s.mu.Unlock()
	if r == nil {
		return nil
	}
	st := r.Stats()
	return &apipkg.DiscoveryStatus{Listen: addr, Received: st.Received, Replied: st.Replied,
		Malformed: st.Malformed, Ignored: st.Ignored, Limited: st.Limited, Errors: st.Errors}
}

// Serve serves HTTPS on ln until ctx is cancelled, then shuts down
// gracefully and flushes the state.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No WriteTimeout: /v1/map long-polls for up to maxWait.
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	s.log.Info("localdns server listening", "addr", ln.Addr().String(), "version", s.version,
		"suffix", s.cfg.Suffix, "data_dir", s.cfg.DataDir, "fingerprint", token.FormatFingerprint(s.fp))

	sweepCtx, stopSweep := context.WithCancel(ctx)
	defer stopSweep()
	go s.sweepLoop(sweepCtx)

	errc := make(chan error, 1)
	go func() { errc <- hs.ServeTLS(ln, "", "") }()
	select {
	case err := <-errc:
		s.Close()
		return err
	case <-ctx.Done():
	}
	s.Close()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := hs.Shutdown(shutCtx)
	<-errc
	if ferr := s.reg.Flush(); ferr != nil {
		return ferr
	}
	s.log.Info("localdns server stopped")
	return err
}

// Close ends pending long-polls and flushes the state. Safe to call twice.
func (s *Server) Close() error {
	s.doneOnce.Do(func() { close(s.done) })
	return s.reg.Flush()
}

func (s *Server) sweepLoop(ctx context.Context) {
	interval := min(s.cfg.Heartbeat/2, 15*time.Second)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.reg.Sweep(); err != nil {
				s.log.Error("sweep", "err", err)
			}
			s.lim.cleanup()
		}
	}
}
