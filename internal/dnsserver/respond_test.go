package dnsserver

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiepduong7c9/localdns/internal/agent"
	"github.com/tiepduong7c9/localdns/internal/api"
)

func testTable() *agent.Table {
	t := agent.NewTable("lan")
	t.SetMap(&api.Map{Epoch: "e1", Version: 7, Suffix: "lan", TTL: 10, Records: []api.Record{
		{Name: "test-vm1", IP: netip.MustParseAddr("192.168.1.31"), Source: api.SourceAuto, Node: "n1", Online: true},
		{Name: "plex", IP: netip.MustParseAddr("192.168.1.20"), Source: api.SourceManual, Online: true},
		{Name: "media.nas", IP: netip.MustParseAddr("192.168.1.21"), Source: api.SourceManual, Online: true},
		{Name: "old", IP: netip.MustParseAddr("192.168.1.40"), Source: api.SourceAuto, Node: "n2", Online: false},
	}})
	return t
}

type qopt func(*dnsmessage.Header, *[]dnsmessage.Resource)

func withEDNS(size int, version uint8) qopt {
	return func(_ *dnsmessage.Header, add *[]dnsmessage.Resource) {
		var h dnsmessage.ResourceHeader
		h.SetEDNS0(size, dnsmessage.RCodeSuccess, false)
		h.TTL |= uint32(version) << 16
		*add = append(*add, dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{}})
	}
}

func withHeader(f func(*dnsmessage.Header)) qopt {
	return func(h *dnsmessage.Header, _ *[]dnsmessage.Resource) { f(h) }
}

func query(t testing.TB, name string, qt dnsmessage.Type, opts ...qopt) []byte {
	t.Helper()
	h := dnsmessage.Header{ID: 0xbeef, RecursionDesired: true}
	var add []dnsmessage.Resource
	for _, o := range opts {
		o(&h, &add)
	}
	m := dnsmessage.Message{
		Header:      h,
		Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET}},
		Additionals: add,
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t testing.TB, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	return m
}

func TestRespond(t *testing.T) {
	snap := testTable().Snapshot()
	A, AAAA := dnsmessage.TypeA, dnsmessage.TypeAAAA
	tests := []struct {
		name   string
		qname  string
		qtype  dnsmessage.Type
		opts   []qopt
		rcode  dnsmessage.RCode
		out    outcome
		aa     bool
		answer string // "A 1.2.3.4", "SOA", "NS", "" = none
		soa    bool   // SOA in authority
	}{
		{"A record", "test-vm1.lan.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.31", false},
		{"case-insensitive", "Test-VM1.LAN.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.31", false},
		{"manual name", "plex.lan.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.20", false},
		{"multi-label manual name", "media.nas.lan.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.21", false},
		{"offline node still resolves", "old.lan.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.40", false},
		{"ANY returns A", "plex.lan.", dnsmessage.TypeALL, nil, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.20", false},
		{"AAAA existing → NODATA", "plex.lan.", AAAA, nil, dnsmessage.RCodeSuccess, outAnswered, true, "", true},
		{"MX existing → NODATA", "plex.lan.", dnsmessage.TypeMX, nil, dnsmessage.RCodeSuccess, outAnswered, true, "", true},
		{"unknown → NXDOMAIN", "nope.lan.", A, nil, dnsmessage.RCodeNameError, outNXDomain, true, "", true},
		{"unknown AAAA → NXDOMAIN", "nope.lan.", AAAA, nil, dnsmessage.RCodeNameError, outNXDomain, true, "", true},
		{"subdomain of a node → NXDOMAIN", "x.test-vm1.lan.", A, nil, dnsmessage.RCodeNameError, outNXDomain, true, "", true},
		{"suffix twice is not the name", "plex.lan.lan.", A, nil, dnsmessage.RCodeNameError, outNXDomain, true, "", true},
		{"empty non-terminal → NODATA", "nas.lan.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "", true},
		{"apex SOA", "lan.", dnsmessage.TypeSOA, nil, dnsmessage.RCodeSuccess, outAnswered, true, "SOA", false},
		{"apex NS", "LAN.", dnsmessage.TypeNS, nil, dnsmessage.RCodeSuccess, outAnswered, true, "NS", false},
		{"apex A → NODATA", "lan.", A, nil, dnsmessage.RCodeSuccess, outAnswered, true, "", true},
		{"outside suffix → REFUSED", "example.com.", A, nil, dnsmessage.RCodeRefused, outRefused, false, "", false},
		{"bare label → REFUSED", "test-vm1.", A, nil, dnsmessage.RCodeRefused, outRefused, false, "", false},
		{"look-alike suffix → REFUSED", "plex.xlan.", A, nil, dnsmessage.RCodeRefused, outRefused, false, "", false},
		{"suffix as label → REFUSED", "lan.example.", A, nil, dnsmessage.RCodeRefused, outRefused, false, "", false},
		{"root → REFUSED", ".", dnsmessage.TypeNS, nil, dnsmessage.RCodeRefused, outRefused, false, "", false},
		{"AXFR → REFUSED", "lan.", dnsmessage.TypeAXFR, nil, dnsmessage.RCodeRefused, outRefused, false, "", false},
		{"EDNS0 echoed", "plex.lan.", A, []qopt{withEDNS(4096, 0)}, dnsmessage.RCodeSuccess, outAnswered, true, "A 192.168.1.20", false},
		{"EDNS1 → BADVERS", "plex.lan.", A, []qopt{withEDNS(4096, 1)}, rcodeBadVers, outError, false, "", false},
		{"two OPT → FORMERR", "plex.lan.", A, []qopt{withEDNS(1232, 0), withEDNS(1232, 0)}, dnsmessage.RCodeFormatError, outError, false, "", false},
		{"NOTIFY → NOTIMP", "plex.lan.", A, []qopt{withHeader(func(h *dnsmessage.Header) { h.OpCode = 4 })}, dnsmessage.RCodeNotImplemented, outError, false, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := query(t, tc.qname, tc.qtype, tc.opts...)
			b, out := respond(snap, req, EDNSUDPSize)
			if out != tc.out {
				t.Errorf("outcome %d, want %d", out, tc.out)
			}
			m := parse(t, b)
			rcode := m.RCode
			var opt *dnsmessage.Resource
			for i := range m.Additionals {
				if m.Additionals[i].Header.Type == dnsmessage.TypeOPT {
					opt = &m.Additionals[i]
				}
			}
			if opt != nil {
				rcode = opt.Header.ExtendedRCode(m.RCode)
			}
			if rcode != tc.rcode {
				t.Errorf("rcode %v, want %v", rcode, tc.rcode)
			}
			if m.ID != 0xbeef || !m.Response || !m.RecursionDesired || m.RecursionAvailable || m.Truncated {
				t.Errorf("header %+v", m.Header)
			}
			if m.Authoritative != tc.aa {
				t.Errorf("AA = %v, want %v", m.Authoritative, tc.aa)
			}
			if tc.out != outError || tc.rcode == rcodeBadVers {
				if len(m.Questions) != 1 || m.Questions[0].Name.String() != tc.qname {
					t.Errorf("question not echoed as sent: %v", m.Questions)
				}
			}
			got := ""
			if len(m.Answers) > 0 {
				switch body := m.Answers[0].Body.(type) {
				case *dnsmessage.AResource:
					got = "A " + netip.AddrFrom4(body.A).String()
					if m.Answers[0].Header.TTL != 10 {
						t.Errorf("A TTL %d, want 10", m.Answers[0].Header.TTL)
					}
					if m.Answers[0].Header.Name.String() != tc.qname {
						t.Errorf("owner %q, want the name as asked %q", m.Answers[0].Header.Name, tc.qname)
					}
				case *dnsmessage.SOAResource:
					got = "SOA"
					if body.Serial != 7 || body.MinTTL != NegativeTTL {
						t.Errorf("SOA %+v", body)
					}
				case *dnsmessage.NSResource:
					got = "NS"
					if body.NS.String() != "localhost." {
						t.Errorf("NS %v", body.NS)
					}
				}
			}
			if len(m.Answers) > 1 {
				t.Errorf("%d answers", len(m.Answers))
			}
			if got != tc.answer {
				t.Errorf("answer %q, want %q", got, tc.answer)
			}
			hasSOA := len(m.Authorities) == 1 && m.Authorities[0].Header.Type == dnsmessage.TypeSOA &&
				m.Authorities[0].Header.Name.String() == "lan." && m.Authorities[0].Header.TTL == NegativeTTL
			if hasSOA != tc.soa || (!tc.soa && len(m.Authorities) != 0) {
				t.Errorf("authority %v, want SOA=%v", m.Authorities, tc.soa)
			}
			wantOPT := len(tc.opts) > 0 && tc.rcode != dnsmessage.RCodeFormatError && tc.rcode != dnsmessage.RCodeNotImplemented
			if (opt != nil) != wantOPT {
				t.Errorf("OPT present = %v, want %v", opt != nil, wantOPT)
			}
			if opt != nil && opt.Header.Class != EDNSUDPSize {
				t.Errorf("OPT UDP size %d, want %d", opt.Header.Class, EDNSUDPSize)
			}
		})
	}
}

func TestRespondMalformed(t *testing.T) {
	snap := testTable().Snapshot()
	good := query(t, "plex.lan.", dnsmessage.TypeA)

	// Dropped: no answer at all.
	resp := good[:0:0]
	resp = append(resp, good...)
	resp[2] |= 0x80 // QR: a response
	for name, req := range map[string][]byte{
		"empty":     nil,
		"short":     {0x12, 0x34, 0x01},
		"response":  resp,
		"oversized": append(append([]byte{}, good...), make([]byte, MaxQuerySize)...),
	} {
		if b, out := respond(snap, req, EDNSUDPSize); b != nil || out != outDropped {
			t.Errorf("%s: answered %x (outcome %d)", name, b, out)
		}
	}

	// FORMERR with the ID kept.
	noQ := append([]byte{}, good[:12]...)
	noQ[5] = 0 // QDCOUNT 0
	twoQ := append([]byte{}, good...)
	twoQ[5] = 2 // claims two questions, has one
	trunc := good[:len(good)-3]
	for name, req := range map[string][]byte{"no question": noQ, "count mismatch": twoQ, "cut question": trunc} {
		b, out := respond(snap, req, EDNSUDPSize)
		if out != outError || b == nil {
			t.Fatalf("%s: outcome %d", name, out)
		}
		m := parse(t, b)
		if m.RCode != dnsmessage.RCodeFormatError || m.ID != 0xbeef {
			t.Errorf("%s: %+v", name, m.Header)
		}
	}
}

func TestRespondTruncation(t *testing.T) {
	snap := testTable().Snapshot()
	full, _ := respond(snap, query(t, "test-vm1.lan.", dnsmessage.TypeA), 0)
	// A UDP cap below the response size: TC set, records dropped, question kept.
	b, out := respond(snap, query(t, "test-vm1.lan.", dnsmessage.TypeA, withEDNS(4096, 0)), len(full)-1)
	if out != outAnswered {
		t.Errorf("outcome %d", out)
	}
	m := parse(t, b)
	if !m.Truncated || len(m.Answers) != 0 || len(m.Questions) != 1 {
		t.Errorf("not truncated: %+v answers=%d", m.Header, len(m.Answers))
	}
	// Without EDNS the 512-byte limit applies, and our answers fit.
	m = parse(t, mustRespond(t, snap, query(t, "test-vm1.lan.", dnsmessage.TypeA), EDNSUDPSize))
	if m.Truncated || len(m.Answers) != 1 {
		t.Errorf("small answer truncated: %+v", m.Header)
	}
	// TCP (cap 0) never truncates.
	m = parse(t, full)
	if m.Truncated || len(m.Answers) != 1 {
		t.Errorf("TCP truncated: %+v", m.Header)
	}
}

func mustRespond(t *testing.T, snap *agent.Snapshot, req []byte, maxUDP int) []byte {
	t.Helper()
	b, _ := respond(snap, req, maxUDP)
	if b == nil {
		t.Fatal("no response")
	}
	return b
}

func TestRespondEmptyTable(t *testing.T) {
	// Agent with no map and no own record yet: the zone exists but is empty.
	snap := agent.NewTable("home.arpa").Snapshot()
	m := parse(t, mustRespond(t, snap, query(t, "x.home.arpa.", dnsmessage.TypeA), EDNSUDPSize))
	if m.RCode != dnsmessage.RCodeNameError || len(m.Authorities) != 1 {
		t.Errorf("%+v", m)
	}
	if !strings.HasSuffix(m.Authorities[0].Header.Name.String(), "home.arpa.") {
		t.Errorf("SOA owner %v", m.Authorities[0].Header.Name)
	}
	m = parse(t, mustRespond(t, snap, query(t, "x.lan.", dnsmessage.TypeA), EDNSUDPSize))
	if m.RCode != dnsmessage.RCodeRefused {
		t.Errorf("other suffix: %v", m.RCode)
	}
}

// FuzzRespond: no input may panic, and every answer must parse with the
// request's ID.
func FuzzRespond(f *testing.F) {
	snap := testTable().Snapshot()
	f.Add(query(f, "plex.lan.", dnsmessage.TypeA))
	f.Add(query(f, "Media.NAS.lan.", dnsmessage.TypeAAAA, withEDNS(1232, 0)))
	f.Add(query(f, "example.com.", dnsmessage.TypeMX, withEDNS(512, 3)))
	f.Add(query(f, "lan.", dnsmessage.TypeSOA))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}) // pointer loop
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, req []byte) {
		for _, limit := range []int{EDNSUDPSize, 0, 20} {
			b, out := respond(snap, req, limit)
			if b == nil {
				if out != outDropped {
					t.Fatalf("nil response with outcome %d", out)
				}
				continue
			}
			var m dnsmessage.Message
			if err := m.Unpack(b); err != nil {
				t.Fatalf("unparseable response %x: %v", b, err)
			}
			if len(req) >= 2 && m.ID != uint16(req[0])<<8|uint16(req[1]) {
				t.Fatalf("ID changed")
			}
			if limit == 0 && len(b) > 65535 {
				t.Fatalf("TCP response too large")
			}
		}
	})
}
