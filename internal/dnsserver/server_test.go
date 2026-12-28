package dnsserver

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/api"
)

// startResponder serves src on a free loopback port until the test ends.
func startResponder(t *testing.T, src agent.Source, opts Options) *Server {
	t.Helper()
	s, err := Listen("127.0.0.1:0", src, opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	for !s.Status().Up {
		time.Sleep(time.Millisecond)
	}
	return s
}

func qctx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func firstA(t *testing.T, r *Response) string {
	t.Helper()
	if r.Msg.RCode != dnsmessage.RCodeSuccess || len(r.Msg.Answers) != 1 {
		t.Fatalf("rcode %v, %d answers", r.Msg.RCode, len(r.Msg.Answers))
	}
	a, ok := r.Msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("answer %T", r.Msg.Answers[0].Body)
	}
	return netip.AddrFrom4(a.A).String()
}

func TestServerUDPAndTCP(t *testing.T) {
	tbl := testTable()
	s := startResponder(t, tbl, Options{})
	for _, tcp := range []bool{false, true} {
		r, err := Query(qctx(t), s.Addr(), "test-vm1.lan", dnsmessage.TypeA, tcp)
		if err != nil {
			t.Fatal(err)
		}
		if got := firstA(t, r); got != "192.168.1.31" {
			t.Errorf("tcp=%v: %s", tcp, got)
		}
		if want := map[bool]string{false: "udp", true: "tcp"}[tcp]; r.Proto != want {
			t.Errorf("proto %s, want %s", r.Proto, want)
		}
		r, err = Query(qctx(t), s.Addr(), "example.com", dnsmessage.TypeA, tcp)
		if err != nil || r.Msg.RCode != dnsmessage.RCodeRefused {
			t.Errorf("tcp=%v outside suffix: %v %v", tcp, r, err)
		}
		r, err = Query(qctx(t), s.Addr(), "nope.lan", dnsmessage.TypeA, tcp)
		if err != nil || r.Msg.RCode != dnsmessage.RCodeNameError {
			t.Errorf("tcp=%v unknown: %v %v", tcp, r, err)
		}
	}

	// A table change shows up in the next answer.
	tbl.SetMap(&api.Map{Epoch: "e1", Version: 8, Suffix: "lan", TTL: 10, Records: []api.Record{
		{Name: "test-vm1", IP: netip.MustParseAddr("192.168.1.99"), Source: api.SourceAuto},
	}})
	r, err := Query(qctx(t), s.Addr(), "TEST-VM1.lan.", dnsmessage.TypeA, false)
	if err != nil || firstA(t, r) != "192.168.1.99" {
		t.Errorf("after change: %v %v", r, err)
	}

	st := s.Status()
	if !st.Up || st.Listen != s.Addr() || st.Queries != 7 || st.Answered != 3 || st.Refused != 2 || st.NXDomain != 2 {
		t.Errorf("status %+v", st)
	}
}

func TestServerGarbageAndPipelining(t *testing.T) {
	s := startResponder(t, testTable(), Options{})

	// UDP garbage: dropped, the server keeps answering.
	c, err := net.Dial("udp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, junk := range [][]byte{{1}, []byte("hello world, not dns"), make([]byte, MaxQuerySize+1)} {
		c.Write(junk)
	}
	if _, err := Query(qctx(t), s.Addr(), "plex.lan", dnsmessage.TypeA, false); err != nil {
		t.Fatal(err)
	}

	// TCP: two queries in one write, answered in order on one connection.
	tc, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	var out []byte
	for _, n := range []string{"plex.lan.", "test-vm1.lan."} {
		q := query(t, n, dnsmessage.TypeA)
		out = binary.BigEndian.AppendUint16(out, uint16(len(q)))
		out = append(out, q...)
	}
	tc.Write(out)
	tc.SetDeadline(time.Now().Add(3 * time.Second))
	for _, want := range []string{"plex.lan.", "test-vm1.lan."} {
		var lb [2]byte
		if _, err := io.ReadFull(tc, lb[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(tc, b); err != nil {
			t.Fatal(err)
		}
		if m := parse(t, b); m.Questions[0].Name.String() != want || len(m.Answers) != 1 {
			t.Errorf("pipelined answer %v", m.Questions)
		}
	}
	// An oversized length prefix closes the connection.
	tc.Write([]byte{0xff, 0xff})
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Error("connection not closed after oversized length")
	}
	// "hello world…" parses as a header with an unknown opcode: NOTIMP.
	waitUntil(t, func() bool { st := s.Status(); return st.Dropped == 3 && st.Errors == 1 })
}

func TestServerTCPLimitAndIdle(t *testing.T) {
	s := startResponder(t, testTable(), Options{MaxTCPConns: 1, TCPIdle: 200 * time.Millisecond})
	c1, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitUntil(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.conns) == 1 })
	c2, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Error("second connection over the limit not closed")
	}
	// The idle connection is closed after TCPIdle.
	c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("idle connection: %v", err)
	}
}

func TestServerCloseStopsServe(t *testing.T) {
	s, err := Listen("127.0.0.1:0", testTable(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	waitUntil(t, func() bool { return s.Status().Up })
	tc, _ := net.Dial("tcp", s.Addr()) // an open connection must not block Close
	defer tc.Close()
	s.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve after Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	if s.Status().Up {
		t.Error("still up")
	}
	s.Close() // idempotent
	// The port is free again.
	s2, err := Listen(s.Addr(), testTable(), Options{})
	if err != nil {
		t.Fatalf("rebind: %v", err)
	}
	s2.Close()
}

func TestListenErrors(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:5335", "192.168.1.10:53", ":5335", "localhost:5335", "127.0.0.1", "[::]:53"} {
		if _, err := Listen(addr, testTable(), Options{}); err == nil || !strings.Contains(err.Error(), "listen") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// Address in use (UDP taken by someone else).
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	_, err = Listen(u.LocalAddr().String(), testTable(), Options{})
	if err == nil || !strings.Contains(err.Error(), "another program") {
		t.Errorf("in use: %v", err)
	}
}

func TestBindErrorMessages(t *testing.T) {
	ap := netip.MustParseAddrPort("127.0.0.153:53")
	err := bindError(ap, "udp", &net.OpError{Op: "listen", Err: syscall.EACCES})
	if !strings.Contains(err.Error(), "privileged") || !strings.Contains(err.Error(), "root") {
		t.Errorf("permission: %v", err)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second) // generous for loaded CI runners
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
