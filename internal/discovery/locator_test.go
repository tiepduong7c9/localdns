package discovery

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tiepduong7c9/localdns/internal/certs"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// fakeMain is a main node on loopback: a pinned-TLS /v1/health endpoint
// plus a discovery responder on its own UDP port.
type fakeMain struct {
	api  string // 127.0.0.1:port
	disc netip.AddrPort
	fp   []byte
	resp *Responder
}

func startFakeMain(t *testing.T, mut func(*Responder)) *fakeMain {
	t.Helper()
	certPEM, keyPEM, err := certs.Generate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	fp := token.Fingerprint(cert.Certificate[0])
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"version":"test","epoch":"e"}`))
	}), TLSConfig: certs.ServerConfig(cert), ErrorLog: log.New(io.Discard, "", 0)}
	go hs.ServeTLS(ln, "", "")
	t.Cleanup(func() { hs.Close() })

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	apiAP := ln.Addr().(*net.TCPAddr).AddrPort()
	r := &Responder{FP: token.FormatFingerprint(fp), Suffix: "lan", APIPort: apiAP.Port(), Epoch: func() string { return "e" }}
	if mut != nil {
		mut(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Serve(ctx, pc); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &fakeMain{api: apiAP.String(), disc: pc.LocalAddr().(*net.UDPAddr).AddrPort(), fp: fp, resp: r}
}

func fastProber(targets ...netip.AddrPort) Prober {
	return Prober{Targets: targets, Tries: 3, Interval: 100 * time.Millisecond, Wait: 300 * time.Millisecond}
}

func TestLocateLoopback(t *testing.T) {
	m := startFakeMain(t, nil)
	l := &Locator{FP: m.fp, Prober: fastProber(m.disc)}
	start := time.Now()
	addr, err := l.Locate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if addr != m.api {
		t.Fatalf("got %s, want %s", addr, m.api)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v (linger should end the round early)", d)
	}
	if st := m.resp.Stats(); st.Replied == 0 {
		t.Errorf("stats %+v", st)
	}
}

func TestLocateRejectsWrongFingerprint(t *testing.T) {
	m := startFakeMain(t, nil)
	other := make([]byte, token.FingerprintLen) // a join token for another server
	l := &Locator{FP: other, Prober: fastProber(m.disc)}
	res, err := l.Run(context.Background())
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err %v", err)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].FPMatch || res.Candidates[0].Verified {
		t.Fatalf("candidates %+v", res.Candidates)
	}
	if !strings.Contains(err.Error(), "does not match the join token") {
		t.Errorf("error text: %v", err)
	}
}

// A rogue responder that copies the real fingerprint but points at a server
// with another certificate fails the TLS check and is not chosen.
func TestLocateForgedReplyFailsTLS(t *testing.T) {
	real := startFakeMain(t, nil)
	imposter := startFakeMain(t, nil)
	rogue := startFakeMain(t, func(r *Responder) {
		r.FP = token.FormatFingerprint(real.fp)
		r.Advertise = netip.MustParseAddrPort(imposter.api)
	})
	l := &Locator{FP: real.fp, Prober: fastProber(rogue.disc)}
	res, err := l.Run(context.Background())
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("forged reply accepted: %v %+v", err, res)
	}
	if len(res.Candidates) != 1 || !res.Candidates[0].FPMatch || res.Candidates[0].Verified ||
		!strings.Contains(res.Candidates[0].Err, "TLS verification failed") {
		t.Fatalf("candidates %+v", res.Candidates)
	}

	// With the real one also answering, the real one wins.
	l.Prober = fastProber(rogue.disc, real.disc)
	addr, err := l.Locate(context.Background())
	if err != nil || addr != real.api {
		t.Fatalf("got %s %v, want %s", addr, err, real.api)
	}
}

func TestLocateNoAnswer(t *testing.T) {
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0") // bound but silent
	defer pc.Close()
	l := &Locator{FP: make([]byte, 16), Prober: fastProber(pc.LocalAddr().(*net.UDPAddr).AddrPort())}
	_, err := l.Locate(context.Background())
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("err %v", err)
	}
}

// Two servers with the same certificate (e.g. a restored backup running
// twice): the lowest address is chosen, every time.
func TestLocateSeveralPicksLowest(t *testing.T) {
	m := startFakeMain(t, nil)
	mk := func(api string) netip.AddrPort {
		r := &Responder{FP: token.FormatFingerprint(m.fp), Advertise: netip.MustParseAddrPort(api)}
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go r.Serve(ctx, pc)
		return pc.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	a := mk("192.168.1.20:7053")
	b := mk("192.168.1.9:7053")
	var mu sync.Mutex
	var verified []string
	l := &Locator{FP: m.fp, Prober: fastProber(a, b), Linger: 300 * time.Millisecond,
		Verify: func(_ context.Context, api string, _ []byte) error {
			mu.Lock()
			verified = append(verified, api)
			mu.Unlock()
			return nil
		}}
	for i := 0; i < 3; i++ {
		addr, err := l.Locate(context.Background())
		if err != nil || addr != "192.168.1.9:7053" {
			t.Fatalf("round %d: %s %v", i, addr, err)
		}
	}
	if len(verified) != 6 {
		t.Errorf("verified %v", verified)
	}
}

func TestProbeIgnoresForeignPackets(t *testing.T) {
	// A "server" that answers with a wrong nonce, garbage, then its real reply.
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q, err := ParseQuery(buf[:n])
		if err != nil {
			return
		}
		bad, _ := EncodeReply(Reply{Nonce: strings.Repeat("0", 32), API: "10.0.0.1:7053", FP: "x", Ver: []int{1}})
		good, _ := EncodeReply(Reply{Nonce: q.Nonce, API: "10.0.0.2:7053", FP: "x", Ver: []int{1}})
		pc.WriteTo(bad, from)
		pc.WriteTo([]byte("junk"), from)
		pc.WriteTo(buf[:n], from) // our own query echoed back (broadcast loop)
		pc.WriteTo(good, from)
		pc.WriteTo(good, from) // duplicate
	}()
	p := fastProber(pc.LocalAddr().(*net.UDPAddr).AddrPort())
	r, err := p.Probe(context.Background(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answers) != 1 || r.Answers[0].Reply.API != "10.0.0.2:7053" || r.Dropped != 3 {
		t.Fatalf("answers %+v dropped %d", r.Answers, r.Dropped)
	}
}

func TestProbeCancel(t *testing.T) {
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer pc.Close()
	p := Prober{Targets: []netip.AddrPort{pc.LocalAddr().(*net.UDPAddr).AddrPort()}, Tries: 3, Interval: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Probe(ctx, nil, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("cancel not prompt")
	}
}

// Retries: a responder that ignores the first query still gets found.
func TestProbeRetries(t *testing.T) {
	m := startFakeMain(t, nil)
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer pc.Close()
	go func() { // proxy that drops the first packet
		buf := make([]byte, 1024)
		for i := 0; ; i++ {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if i == 0 {
				continue
			}
			if out := m.resp.Handle(buf[:n], from.(*net.UDPAddr).AddrPort()); out != nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	l := &Locator{FP: m.fp, Prober: fastProber(pc.LocalAddr().(*net.UDPAddr).AddrPort())}
	if addr, err := l.Locate(context.Background()); err != nil || addr != m.api {
		t.Fatalf("%s %v", addr, err)
	}
}

func TestProbeBroadcastTargetsFromInterfaces(t *testing.T) {
	var sentTo []string
	var mu sync.Mutex
	p := Prober{
		Port:  7999,
		Tries: 2, Interval: 20 * time.Millisecond, Wait: 20 * time.Millisecond,
		Interfaces: func() ([]Interface, error) {
			return []Interface{{Name: "en0", Flags: net.FlagUp | net.FlagBroadcast, Addrs: []netip.Prefix{pfx("192.0.2.10/24")}}}, nil
		},
		Listen: func() (net.PacketConn, error) {
			c, err := net.ListenPacket("udp4", "127.0.0.1:0")
			return &recordConn{PacketConn: c, mu: &mu, to: &sentTo}, err
		},
	}
	r, err := p.Probe(context.Background(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Targets) != 2 {
		t.Fatalf("targets %v", r.Targets)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(sentTo, " ") != "192.0.2.255:7999 255.255.255.255:7999 192.0.2.255:7999 255.255.255.255:7999" {
		t.Errorf("sent to %v", sentTo)
	}
}

// recordConn records destinations instead of sending (no packets leave the machine).
type recordConn struct {
	net.PacketConn
	mu *sync.Mutex
	to *[]string
}

func (c *recordConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	*c.to = append(*c.to, addr.String())
	c.mu.Unlock()
	return len(b), nil
}
