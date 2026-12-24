package discovery

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testNonce = "00112233445566778899aabbccddeeff"

func TestQueryRoundTrip(t *testing.T) {
	pkt, err := EncodeQuery(Query{Nonce: testNonce})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != QuerySize {
		t.Fatalf("query is %d bytes, want %d", len(pkt), QuerySize)
	}
	if string(pkt[:4]) != Magic || pkt[4] != Version || pkt[5] != TypeQuery || pkt[6] != 0 || pkt[7] != 0 {
		t.Fatalf("bad header % x", pkt[:8])
	}
	q, err := ParseQuery(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if q.Nonce != testNonce || len(q.Want) != 1 || q.Want[0] != Version {
		t.Fatalf("got %+v", q)
	}
	if _, err := EncodeQuery(Query{Nonce: "short"}); err == nil {
		t.Error("bad nonce accepted")
	}
}

func TestReplyRoundTrip(t *testing.T) {
	r := Reply{Nonce: testNonce, API: "192.168.1.10:7053", FP: "abcdefghijklmnopqrstuvwxyz", Suffix: "lan", Epoch: strings.Repeat("e", 32), Ver: []int{1}, Host: "nas"}
	pkt, err := EncodeReply(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseReply(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if got.API != r.API || got.FP != r.FP || got.Nonce != r.Nonce || got.Host != "nas" || got.Epoch != r.Epoch {
		t.Fatalf("got %+v", got)
	}
	// A query is not a reply and vice versa.
	if _, err := ParseQuery(pkt); !errors.Is(err, ErrType) {
		t.Errorf("reply parsed as query: %v", err)
	}
	q, _ := EncodeQuery(Query{Nonce: testNonce})
	if _, err := ParseReply(q); !errors.Is(err, ErrType) {
		t.Errorf("query parsed as reply: %v", err)
	}
}

func withHeader(ver, typ byte, body string) []byte {
	return append([]byte{'L', 'D', 'N', 'S', ver, typ, 0, 0}, body...)
}

func TestDecodeRejects(t *testing.T) {
	okBody := `{"nonce":"` + testNonce + `"}`
	cases := map[string]struct {
		pkt  []byte
		want error
	}{
		"empty":         {nil, ErrShort},
		"header only":   {withHeader(1, 1, ""), ErrShort},
		"bad magic":     {append([]byte("XDNS\x01\x01\x00\x00"), okBody...), ErrMagic},
		"version 2":     {withHeader(2, 1, okBody), ErrVersion},
		"version 0":     {withHeader(0, 1, okBody), ErrVersion},
		"type 3":        {withHeader(1, 3, okBody), ErrType},
		"too long":      {withHeader(1, 1, okBody+strings.Repeat(" ", MaxPacket)), ErrLong},
		"not json":      {withHeader(1, 1, "hello world"), ErrPayload},
		"json array":    {withHeader(1, 1, `[1,2]`), ErrPayload},
		"trailing":      {withHeader(1, 1, okBody+`{}`), ErrPayload},
		"trailing junk": {withHeader(1, 1, okBody+`x`), ErrPayload},
		"no nonce":      {withHeader(1, 1, `{}`), ErrPayload},
		"short nonce":   {withHeader(1, 1, `{"nonce":"abcd"}`), ErrPayload},
		"upper nonce":   {withHeader(1, 1, `{"nonce":"`+strings.ToUpper(testNonce)+`"}`), ErrPayload},
		"non-hex nonce": {withHeader(1, 1, `{"nonce":"`+strings.Repeat("zz", 16)+`"}`), ErrPayload},
		"wrong want":    {withHeader(1, 1, `{"nonce":"`+testNonce+`","want":[7]}`), ErrVersion},
	}
	for name, c := range cases {
		if _, err := ParseQuery(c.pkt); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// Unknown fields and reserved bits are tolerated (forward compatible).
	pkt := withHeader(1, 1, `{"nonce":"`+testNonce+`","want":[1,2],"future":{"x":1}}`)
	pkt[6], pkt[7] = 0xff, 0x01
	if _, err := ParseQuery(pkt); err != nil {
		t.Errorf("forward-compatible query rejected: %v", err)
	}
}

func TestParseReplyRejectsBadFields(t *testing.T) {
	base := func(api, fp string) []byte {
		return withHeader(1, 2, `{"nonce":"`+testNonce+`","api":"`+api+`","fp":"`+fp+`","suffix":"lan","epoch":"e","ver":[1]}`)
	}
	for _, api := range []string{"", "nas:7053", "192.168.1.10", "192.168.1.10:0", "[::1]:7053", "0.0.0.0:7053", "255.255.255.255:7053", "224.0.0.1:7053"} {
		if _, err := ParseReply(base(api, "fp")); err == nil {
			t.Errorf("api %q accepted", api)
		}
	}
	if _, err := ParseReply(base("192.168.1.10:7053", "")); err == nil {
		t.Error("empty fp accepted")
	}
	if _, err := ParseReply(base("127.0.0.1:7053", "fp")); err != nil {
		t.Errorf("loopback api rejected: %v", err)
	}
}

// FuzzParse: arbitrary bytes never panic, and anything accepted re-encodes
// within the size limit.
func FuzzParse(f *testing.F) {
	q, _ := EncodeQuery(Query{Nonce: testNonce})
	r, _ := EncodeReply(Reply{Nonce: testNonce, API: "10.0.0.1:7053", FP: "x", Ver: []int{1}})
	f.Add(q)
	f.Add(r)
	f.Add([]byte("LDNS\x01\x01\x00\x00{}"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := ParseQuery(b); err == nil {
			if _, err := EncodeQuery(Query{Nonce: q.Nonce, Want: q.Want}); err != nil && len(q.Want) < 50 {
				t.Errorf("accepted query does not re-encode: %v", err)
			}
		}
		ParseReply(b)
		resp := &Responder{FP: "fp", Suffix: "lan", APIPort: 7053, Limiter: &RateLimiter{PerSourceRate: 1e9, PerSourceBurst: 1e9, GlobalRate: 1e9, GlobalBurst: 1e9},
			LocalAddrFor: func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("10.0.0.1"), nil }}
		if out := resp.Handle(b, netip.MustParseAddrPort("10.0.0.2:5000")); len(out) > len(b) {
			t.Errorf("amplification: %d-byte reply to %d-byte packet", len(out), len(b))
		}
	})
}

// --- responder ---

func testResponder() *Responder {
	return &Responder{
		FP: "abcdefghijklmnopqrstuvwxyz", Suffix: "lan", APIPort: 7053, Host: "nas",
		Epoch:        func() string { return strings.Repeat("e", 32) },
		LocalAddrFor: func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("192.168.1.10"), nil },
	}
}

func TestResponderAnswers(t *testing.T) {
	r := testResponder()
	q, _ := EncodeQuery(Query{Nonce: testNonce})
	out := r.Handle(q, netip.MustParseAddrPort("192.168.1.50:40000"))
	if out == nil {
		t.Fatal("no reply")
	}
	rep, err := ParseReply(out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Nonce != testNonce || rep.API != "192.168.1.10:7053" || rep.FP != r.FP || rep.Suffix != "lan" || rep.Host != "nas" {
		t.Fatalf("got %+v", rep)
	}
	r.Advertise = netip.MustParseAddrPort("10.1.2.3:8443")
	rep, _ = ParseReply(r.Handle(q, netip.MustParseAddrPort("192.168.1.51:40000")))
	if rep.API != "10.1.2.3:8443" {
		t.Errorf("advertise ignored: %s", rep.API)
	}
}

func TestResponderNoAmplification(t *testing.T) {
	r := testResponder()
	// A valid but unpadded query is smaller than the reply: no answer.
	small := withHeader(1, 1, `{"nonce":"`+testNonce+`"}`)
	if out := r.Handle(small, netip.MustParseAddrPort("192.168.1.50:1")); out != nil {
		t.Fatalf("answered a %d-byte query with %d bytes", len(small), len(out))
	}
	if r.Stats().Ignored != 1 {
		t.Errorf("stats %+v", r.Stats())
	}
	// Padded just enough: answered, and never larger than the query.
	for pad := 0; pad < 400; pad += 7 {
		pkt := withHeader(1, 1, `{"nonce":"`+testNonce+`","pad":"`+strings.Repeat(".", pad)+`"}`)
		out := r.Handle(pkt, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(pad >> 8), byte(pad)}), 1))
		if len(out) > len(pkt) {
			t.Fatalf("pad %d: reply %d > query %d", pad, len(out), len(pkt))
		}
	}
}

func TestResponderDropsSilently(t *testing.T) {
	r := testResponder()
	q, _ := EncodeQuery(Query{Nonce: testNonce})
	rep, _ := EncodeReply(Reply{Nonce: testNonce, API: "10.0.0.1:7053", FP: "x", Ver: []int{1}})
	src := netip.MustParseAddrPort("192.168.1.50:40000")
	for name, c := range map[string]struct {
		pkt []byte
		src netip.AddrPort
	}{
		"garbage":       {[]byte("GET / HTTP/1.1\r\n\r\n"), src},
		"reply":         {rep, src},
		"zero port":     {q, netip.MustParseAddrPort("192.168.1.50:0")},
		"broadcast src": {q, netip.MustParseAddrPort("255.255.255.255:1")},
		"multicast src": {q, netip.MustParseAddrPort("224.0.0.251:5353")},
		"unspec src":    {q, netip.MustParseAddrPort("0.0.0.0:1")},
		"ipv6 src":      {q, netip.MustParseAddrPort("[fe80::1]:1")},
	} {
		if out := r.Handle(c.pkt, c.src); out != nil {
			t.Errorf("%s: answered", name)
		}
	}
	st := r.Stats()
	if st.Replied != 0 || st.Malformed != 1 || st.Ignored != 6 {
		t.Errorf("stats %+v", st)
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := &RateLimiter{PerSourceRate: 4, PerSourceBurst: 8, GlobalRate: 1, GlobalBurst: 20, MaxSources: 3, Now: func() time.Time { return now }}
	a := netip.MustParseAddr("10.0.0.1")
	n := 0
	for i := 0; i < 20; i++ {
		if l.Allow(a) {
			n++
		}
	}
	if n != 8 {
		t.Fatalf("burst: %d allowed, want 8", n)
	}
	now = now.Add(500 * time.Millisecond) // refills 2
	if !l.Allow(a) || !l.Allow(a) || l.Allow(a) {
		t.Error("refill rate")
	}
	// Other sources are unaffected by a's exhaustion...
	if !l.Allow(netip.MustParseAddr("10.0.0.2")) {
		t.Error("second source blocked")
	}
	// ...until the global budget (20) is used up.
	used := 8 + 2 + 1
	for i := 0; i < 8; i++ {
		if l.Allow(netip.MustParseAddr("10.0.0.3")) {
			used++
		}
	}
	if used != 19 {
		t.Fatalf("used %d", used)
	}
	if l.Allow(netip.MustParseAddr("10.0.0.2")) && l.Allow(netip.MustParseAddr("10.0.0.2")) {
		t.Error("global limit not enforced")
	}
	// The source table is bounded: a 4th source is refused while 3 are tracked.
	if l.Allow(netip.MustParseAddr("10.0.0.4")) {
		t.Error("source table overflow")
	}
	// After a quiet period the table is swept and the new source is allowed.
	now = now.Add(time.Minute)
	if !l.Allow(netip.MustParseAddr("10.0.0.4")) {
		t.Error("not allowed after sweep")
	}
	if l.tracked() > 2 {
		t.Errorf("tracked %d after sweep", l.tracked())
	}
}

func TestResponderRateLimited(t *testing.T) {
	r := testResponder()
	q, _ := EncodeQuery(Query{Nonce: testNonce})
	src := netip.MustParseAddrPort("192.168.1.50:40000")
	answered := 0
	for i := 0; i < 50; i++ {
		if r.Handle(q, src) != nil {
			answered++
		}
	}
	if answered != 8 || r.Stats().Limited != 42 {
		t.Errorf("answered %d, stats %+v", answered, r.Stats())
	}
}

// --- interfaces ---

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestBroadcastTargets(t *testing.T) {
	up := net.FlagUp | net.FlagBroadcast | net.FlagMulticast
	ifs := []Interface{
		{Name: "lo0", Flags: net.FlagUp | net.FlagLoopback, Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
		{Name: "en0", Flags: up, Addrs: []netip.Prefix{pfx("192.168.1.31/24"), pfx("fe80::1/64"), pfx("169.254.3.4/16")}},
		{Name: "en1", Flags: up, Addrs: []netip.Prefix{pfx("10.20.30.40/22"), pfx("192.168.1.32/24")}}, // same subnet twice → once
		{Name: "en2", Flags: net.FlagBroadcast, Addrs: []netip.Prefix{pfx("10.9.9.9/24")}},             // down
		{Name: "utun3", Flags: net.FlagUp | net.FlagPointToPoint, Addrs: []netip.Prefix{pfx("100.101.102.103/32")}},
		{Name: "tailscale0", Flags: up, Addrs: []netip.Prefix{pfx("100.64.0.5/10")}},
		{Name: "wg0", Flags: up, Addrs: []netip.Prefix{pfx("10.8.0.2/24")}},
		{Name: "docker0", Flags: up, Addrs: []netip.Prefix{pfx("172.17.0.1/16")}},
		{Name: "veth12ab", Flags: up, Addrs: []netip.Prefix{pfx("172.18.0.1/16")}},
		{Name: "awdl0", Flags: up, Addrs: []netip.Prefix{pfx("fe80::2/64")}},
		{Name: "eth9", Flags: up, Addrs: []netip.Prefix{pfx("10.0.0.1/31"), pfx("10.0.0.9/32")}},         // no broadcast in /31, /32
		{Name: "gif0", Flags: net.FlagUp | net.FlagMulticast, Addrs: []netip.Prefix{pfx("10.7.7.7/24")}}, // no broadcast flag
		{Name: "bridge100", Flags: up, Addrs: []netip.Prefix{pfx("192.168.64.1/24")}},
	}
	got, skipped := BroadcastTargets(ifs, 7054)
	var addrs []string
	for _, g := range got {
		addrs = append(addrs, g.Addr.String()+"@"+g.Via)
	}
	want := []string{"192.168.1.255:7054@en0", "10.20.31.255:7054@en1", "192.168.64.255:7054@bridge100", "255.255.255.255:7054@"}
	if strings.Join(addrs, " ") != strings.Join(want, " ") {
		t.Errorf("targets:\n got %v\nwant %v", addrs, want)
	}
	s := strings.Join(skipped, ", ")
	for _, w := range []string{"lo0 (loopback)", "en2 (down)", "utun3 (point-to-point)", "tailscale0 (VPN/virtual)", "wg0 (VPN/virtual)",
		"docker0 (VPN/virtual)", "veth12ab (VPN/virtual)", "awdl0 (VPN/virtual)", "eth9 (no usable IPv4 subnet)", "gif0 (no broadcast)"} {
		if !strings.Contains(s, w) {
			t.Errorf("skipped list lacks %q: %s", w, s)
		}
	}
	// Nothing usable: only the limited broadcast.
	got, _ = BroadcastTargets(nil, 1)
	if len(got) != 1 || got[0].Addr.String() != "255.255.255.255:1" {
		t.Errorf("empty: %v", got)
	}
}

func TestDirectedBroadcast(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.31/24": "192.168.1.255", "10.1.2.3/8": "10.255.255.255", "172.16.5.4/12": "172.31.255.255",
		"192.168.1.1/30": "192.168.1.3",
	} {
		got, ok := directedBroadcast(pfx(in))
		if !ok || got.String() != want {
			t.Errorf("%s: %v %v", in, got, ok)
		}
	}
	for _, bad := range []string{"10.0.0.1/31", "10.0.0.1/32", "10.0.0.1/7", "169.254.1.1/16", "127.0.0.1/8", "::1/128"} {
		if _, ok := directedBroadcast(pfx(bad)); ok {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestEncodedSizes(t *testing.T) {
	// The largest realistic reply fits well inside a padded query.
	r := Reply{Nonce: testNonce, API: "255.255.255.254:65535", FP: strings.Repeat("a", 26), Suffix: strings.Repeat("s", 63),
		Epoch: strings.Repeat("e", 32), Ver: []int{1}, Host: strings.Repeat("h", 64)}
	out, err := EncodeReply(r)
	if err != nil || len(out) >= QuerySize {
		t.Fatalf("reply %d bytes, err %v", len(out), err)
	}
	if !bytes.HasPrefix(out, []byte("LDNS\x01\x02")) {
		t.Error("header")
	}
}
