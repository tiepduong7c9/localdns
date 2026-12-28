package join_test

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/discovery"
	"github.com/tiepduong7c9/localdns/internal/join"
	"github.com/tiepduong7c9/localdns/internal/server"
	"github.com/tiepduong7c9/localdns/internal/token"
)

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

// startServer runs a real main node on loopback.
func startServer(t *testing.T) (*server.Server, string) {
	t.Helper()
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RegisterSelf = false
	s, err := server.New(cfg, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(c, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return s, ln.Addr().String()
}

// serveTLS serves h over TLS with a fresh self-signed certificate.
func serveTLS(t *testing.T, h http.Handler) (addr string, cert tls.Certificate) {
	t.Helper()
	certPEM, keyPEM, err := certs.Generate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", certs.ServerConfig(cert))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: h}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return ln.Addr().String(), cert
}

func request(host string) join.Request {
	return join.Request{NodeID: strings.Repeat("ab", 16), Hostname: host, OS: "linux", Version: "test",
		IP: netip.MustParseAddr("192.168.1.50")}
}

func adminClient(s *server.Server, addr string) *client.Client {
	return client.New(addr, s.Fingerprint(), s.AdminToken())
}

// A relay in the middle terminates the agent's TLS with its own
// certificate and forwards every request unchanged to the real main node
// (so both sides see the same nonces). The codes differ because the agent's
// includes the relay's certificate: the admin cannot approve the agent's code.
func TestMITMRelayGetsDifferentCodes(t *testing.T) {
	s, addr := startServer(t)
	upstream, _ := url.Parse("https://" + addr)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	relay, relayCert := serveTLS(t, proxy)

	sess, err := join.Start(ctx(t), relay, request("victim"))
	if err != nil {
		t.Fatal(err)
	}
	if token.FormatFingerprint(sess.Pin()) != token.FormatFingerprint(token.Fingerprint(relayCert.Certificate[0])) {
		t.Fatal("the session should have recorded the relay's certificate")
	}
	pend, err := adminClient(s, addr).Joins(ctx(t))
	if err != nil || len(pend) != 1 {
		t.Fatalf("pending = %+v, %v", pend, err)
	}
	if pend[0].Code == sess.Code() {
		t.Fatalf("relay produced matching codes (%s): the certificate is not bound", sess.Code())
	}
	// The admin types the code the new machine shows: no such request here.
	_, err = adminClient(s, addr).ApproveJoin(ctx(t), sess.Code(), "")
	var ce *client.Error
	if !errors.As(err, &ce) || ce.Code != api.CodeJoinUnknown {
		t.Fatalf("approve the agent's code: %v", err)
	}
}

// Without a relay the codes match (control for the test above).
func TestDirectCodesMatch(t *testing.T) {
	s, addr := startServer(t)
	sess, err := join.Start(ctx(t), addr, request("box"))
	if err != nil {
		t.Fatal(err)
	}
	pend, err := adminClient(s, addr).Joins(ctx(t))
	if err != nil || len(pend) != 1 || pend[0].Code != sess.Code() {
		t.Fatalf("pending = %+v (agent %s), %v", pend, sess.Code(), err)
	}
}

// fakeServer answers the join protocol; reveal returns revealNonce for a
// commitment to commitNonce (an honest server uses the same nonce).
func fakeServer(t *testing.T, commitNonce, revealNonce []byte) string {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(api.JoinStarted{RequestID: "fake", ServerCommit: hex.EncodeToString(join.ServerCommit(commitNonce)),
			Expires: time.Now().Add(time.Minute)})
	})
	mux.HandleFunc("POST /v1/join/reveal", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.JoinRevealed{ServerNonce: hex.EncodeToString(revealNonce)})
	})
	addr, _ := serveTLS(t, mux)
	return addr
}

// A server cannot pick its nonce after seeing the agent's: the agent
// rejects a nonce that does not open the commitment.
func TestServerCannotChangeItsNonce(t *testing.T) {
	n := join.NewNonce()
	if _, err := join.Start(ctx(t), fakeServer(t, n, n), request("box")); err != nil {
		t.Fatalf("honest fake server: %v", err)
	}
	if _, err := join.Start(ctx(t), fakeServer(t, n, join.NewNonce()), request("box")); !errors.Is(err, join.ErrServerCommit) {
		t.Fatalf("changed nonce: %v", err)
	}
}

// The certificate seen first is enforced for the rest of the exchange.
func TestCertificateChangeMidExchange(t *testing.T) {
	_, addr := startServer(t)
	// Proxy every new TCP connection to a different TLS server: first the
	// real main node, then a fake one with another certificate.
	fake, _ := serveTLS(t, http.NotFoundHandler())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for i := 0; ; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			target := addr
			if i > 0 {
				target = fake
			}
			go pipe(c, target)
		}
	}()
	tofu := &certs.TOFU{}
	tr := &http.Transport{TLSClientConfig: tofu.Config(), DisableKeepAlives: true}
	hc := &http.Client{Transport: tr}
	if _, err := hc.Get("https://" + ln.Addr().String() + "/v1/health"); err != nil {
		t.Fatal(err)
	}
	_, err = hc.Get("https://" + ln.Addr().String() + "/v1/health")
	if err == nil || !strings.Contains(err.Error(), certs.ErrCertChanged.Error()) {
		t.Fatalf("second connection to another certificate: %v", err)
	}
}

func pipe(c net.Conn, target string) {
	defer c.Close()
	u, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer u.Close()
	go func() { buf := make([]byte, 32<<10); copyConn(u, c, buf) }()
	copyConn(c, u, make([]byte, 32<<10))
}

func copyConn(dst, src net.Conn, buf []byte) {
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			dst.Close()
			return
		}
	}
}

func TestCancel(t *testing.T) {
	s, addr := startServer(t)
	sess, err := join.Start(ctx(t), addr, request("box"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Cancel(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if pend, _ := adminClient(s, addr).Joins(ctx(t)); len(pend) != 0 {
		t.Fatalf("withdrawn request listed: %+v", pend)
	}
	if _, err := sess.Wait(ctx(t)); !errors.Is(err, join.ErrExpired) {
		t.Fatalf("wait after cancel: %v", err)
	}
}

func TestDiscoverWithoutToken(t *testing.T) {
	// One responder: found. Two with different certificates: an error
	// naming both (the user picks with --server). None: ErrNotFound.
	s1, disc1 := startDiscovery(t)
	_, disc2 := startDiscovery(t)
	p := discovery.Prober{Targets: []netip.AddrPort{disc1}, Tries: 1, Interval: 50 * time.Millisecond, Wait: 300 * time.Millisecond}
	a, err := join.Discover(ctx(t), p)
	if err != nil {
		t.Fatal(err)
	}
	if a.Reply.FP != token.FormatFingerprint(s1.Fingerprint()) {
		t.Fatalf("found %+v", a.Reply)
	}
	p.Targets = append(p.Targets, disc2)
	if _, err := join.Discover(ctx(t), p); err == nil || !strings.Contains(err.Error(), "several main nodes answered") {
		t.Fatalf("two main nodes: %v", err)
	}
	p.Targets = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}
	if _, err := join.Discover(ctx(t), p); !errors.Is(err, discovery.ErrNotFound) {
		t.Fatalf("nothing answers: %v", err)
	}
}

// startDiscovery runs a server's discovery responder on loopback.
func startDiscovery(t *testing.T) (*server.Server, netip.AddrPort) {
	t.Helper()
	s, addr := startServer(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(addr)
	c, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.ServeDiscovery(c, pc, ap.Port()); close(done) }()
	t.Cleanup(func() { cancel(); pc.Close(); <-done })
	return s, netip.MustParseAddrPort(pc.LocalAddr().String())
}
