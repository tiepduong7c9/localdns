// Package dnsserver is the agent's local DNS responder (DESIGN.md §8): a
// tiny authoritative server for the suffix zone (".lan"), on loopback, UDP
// and TCP. It answers from an agent.Source and refuses everything else.
package dnsserver

import (
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiepduong7c9/localdns/internal/agent"
)

const (
	// MaxQuerySize: larger requests are dropped. Real queries for our zone
	// are well under 300 bytes; this only bounds work on garbage input.
	MaxQuerySize = 4096
	// EDNSUDPSize is the UDP payload size we advertise and accept at most
	// (the DNS flag day 2020 value).
	EDNSUDPSize = 1232
	// NegativeTTL is the SOA minimum / negative-caching TTL (RFC 2308).
	NegativeTTL = 5
	// minUDPSize is the classic DNS UDP limit (no EDNS).
	minUDPSize = 512
	// rcodeBadVers is the extended RCODE for an unsupported EDNS version.
	rcodeBadVers dnsmessage.RCode = 16
	// typeIXFR is not defined by dnsmessage.
	typeIXFR dnsmessage.Type = 251
)

// outcome classifies a response for the counters.
type outcome int

const (
	outAnswered outcome = iota // NOERROR (with or without records)
	outNXDomain
	outRefused
	outError   // FORMERR, NOTIMP, SERVFAIL, BADVERS
	outDropped // not answered at all
)

// edns is what we learned from the request's OPT record.
type edns struct {
	present bool
	size    int   // requester's UDP payload size
	version uint8 // EDNS version
}

// reply is a response before it is packed.
type reply struct {
	rcode     dnsmessage.RCode // may be extended (BADVERS)
	aa        bool
	answers   []dnsmessage.Resource
	authority []dnsmessage.Resource
}

// respond builds the response to one request. maxUDP is the UDP size cap
// (EDNSUDPSize in production; 0 means TCP, no cap). It returns nil when the
// request must not be answered (unparseable header, or a response packet).
// It never panics on any input (see FuzzRespond).
func respond(snap *agent.Snapshot, req []byte, maxUDP int) ([]byte, outcome) {
	if len(req) > MaxQuerySize {
		return nil, outDropped
	}
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil || h.Response {
		// Too short to carry an ID, or a response: answering responses
		// could start a loop. Drop silently.
		return nil, outDropped
	}
	hdr := dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired}
	if h.OpCode != 0 { // only QUERY
		return pack(hdr, nil, reply{rcode: dnsmessage.RCodeNotImplemented}, edns{}, maxUDP), outError
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return pack(hdr, nil, reply{rcode: dnsmessage.RCodeFormatError}, edns{}, maxUDP), outError
	}
	q := &qs[0]
	e, err := parseEDNS(&p)
	if err != nil {
		return pack(hdr, q, reply{rcode: dnsmessage.RCodeFormatError}, edns{}, maxUDP), outError
	}
	if e.present && e.version != 0 { // RFC 6891 §6.1.3
		return pack(hdr, q, reply{rcode: rcodeBadVers}, e, maxUDP), outError
	}
	r, out := answer(snap, q)
	return pack(hdr, q, r, e, maxUDP), out
}

// parseEDNS skips the answer and authority sections and reads the OPT record
// from the additional section. More than one OPT is a format error.
func parseEDNS(p *dnsmessage.Parser) (edns, error) {
	var e edns
	if err := p.SkipAllAnswers(); err != nil {
		return e, err
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return e, err
	}
	for {
		h, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			return e, nil
		}
		if err != nil {
			return e, err
		}
		if h.Type == dnsmessage.TypeOPT {
			if e.present {
				return e, errDupOPT
			}
			e = edns{present: true, size: int(h.Class), version: uint8(h.TTL >> 16)}
		}
		if err := p.SkipAdditional(); err != nil {
			return e, err
		}
	}
}

type dnsError string

func (e dnsError) Error() string { return string(e) }

const errDupOPT = dnsError("more than one OPT record")

// answer decides the response for one question against the snapshot.
func answer(snap *agent.Snapshot, q *dnsmessage.Question) (reply, outcome) {
	suffix := snap.Suffix
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	inZone := name == suffix || strings.HasSuffix(name, "."+suffix)
	if !inZone || (q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY) {
		// Not ours. REFUSED makes resolvers move on to the next server at once.
		return reply{rcode: dnsmessage.RCodeRefused}, outRefused
	}
	switch q.Type {
	case dnsmessage.TypeAXFR, typeIXFR:
		return reply{rcode: dnsmessage.RCodeRefused}, outRefused
	}
	soa, ok := soaRecord(snap)
	if !ok {
		return reply{rcode: dnsmessage.RCodeServerFailure}, outError
	}
	nodata := reply{rcode: dnsmessage.RCodeSuccess, aa: true, authority: []dnsmessage.Resource{soa}}

	if name == suffix { // zone apex: synthetic SOA and NS, nothing else
		switch q.Type {
		case dnsmessage.TypeSOA:
			return reply{aa: true, answers: []dnsmessage.Resource{soa}}, outAnswered
		case dnsmessage.TypeNS, dnsmessage.TypeALL:
			ns := dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: soa.Header.Name, Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: uint32(max(snap.TTL, 0))},
				Body:   &dnsmessage.NSResource{NS: nsName},
			}
			if q.Type == dnsmessage.TypeALL {
				return reply{aa: true, answers: []dnsmessage.Resource{soa, ns}}, outAnswered
			}
			return reply{aa: true, answers: []dnsmessage.Resource{ns}}, outAnswered
		}
		return nodata, outAnswered
	}

	// name has exactly one ".suffix"; Lookup strips it once, so "x.lan.lan"
	// looks up "x.lan" (not found), never "x".
	rec, found := snap.Lookup(name)
	if !found {
		if hasDescendant(snap, strings.TrimSuffix(name, "."+suffix)) {
			// Empty non-terminal ("plex.lan" when only "media.plex.lan"
			// exists): the name exists, it just has no records (RFC 8020).
			return nodata, outAnswered
		}
		nx := nodata
		nx.rcode = dnsmessage.RCodeNameError
		return nx, outNXDomain
	}
	switch q.Type {
	case dnsmessage.TypeA, dnsmessage.TypeALL:
		a := dnsmessage.Resource{
			// Owner name as asked: keeps the requester's case (0x20 randomisation).
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: uint32(max(snap.TTL, 0))},
			Body:   &dnsmessage.AResource{A: rec.IP.As4()},
		}
		return reply{aa: true, answers: []dnsmessage.Resource{a}}, outAnswered
	}
	// AAAA (IPv4 only in v1), MX, TXT, …: the name exists, no such data.
	return nodata, outAnswered
}

// nsName is the synthetic name server of the zone: we serve on loopback, so
// "localhost." is both true and resolvable everywhere.
var nsName = dnsmessage.MustNewName("localhost.")

// soaRecord is the synthetic SOA of the zone. The serial follows the map version.
func soaRecord(snap *agent.Snapshot) (dnsmessage.Resource, bool) {
	apex, err := dnsmessage.NewName(snap.Suffix + ".")
	if err != nil {
		return dnsmessage.Resource{}, false
	}
	mbox, err := dnsmessage.NewName("hostmaster." + snap.Suffix + ".")
	if err != nil {
		return dnsmessage.Resource{}, false
	}
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: apex, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: NegativeTTL},
		Body: &dnsmessage.SOAResource{
			NS: nsName, MBox: mbox, Serial: uint32(snap.Version),
			Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: NegativeTTL,
		},
	}, true
}

// hasDescendant reports whether some record lies below label (e.g.
// "media.plex" below "plex").
func hasDescendant(snap *agent.Snapshot, label string) bool {
	for _, r := range snap.Records {
		if strings.HasSuffix(r.Name, "."+label) {
			return true
		}
	}
	return false
}

// pack builds the wire message. For UDP it sets the TC bit and drops the
// records if the response would exceed the requester's size limit.
func pack(hdr dnsmessage.Header, q *dnsmessage.Question, r reply, e edns, maxUDP int) []byte {
	hdr.RCode = r.rcode & 0xF // the upper bits go into the OPT record
	hdr.Authoritative = r.aa
	msg, err := build(hdr, q, r, e)
	if err == nil && maxUDP > 0 {
		limit := minUDPSize
		if e.present {
			limit = min(max(e.size, minUDPSize), maxUDP)
		}
		if len(msg) > limit {
			hdr.Truncated = true
			msg, err = build(hdr, q, reply{rcode: r.rcode}, e)
		}
	}
	if err != nil {
		// Cannot happen with the records we build; answer SERVFAIL rather
		// than nothing so the client does not wait for a timeout.
		hdr.RCode = dnsmessage.RCodeServerFailure
		hdr.Truncated = false
		msg, _ = build(hdr, nil, reply{}, edns{})
	}
	return msg
}

func build(hdr dnsmessage.Header, q *dnsmessage.Question, r reply, e edns) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if q != nil {
		if err := b.Question(*q); err != nil {
			return nil, err
		}
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	for _, rr := range r.answers {
		if err := add(&b, rr); err != nil {
			return nil, err
		}
	}
	if err := b.StartAuthorities(); err != nil {
		return nil, err
	}
	for _, rr := range r.authority {
		if err := add(&b, rr); err != nil {
			return nil, err
		}
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	if e.present { // echo OPT (RFC 6891), carrying the extended RCODE bits
		var oh dnsmessage.ResourceHeader
		if err := oh.SetEDNS0(EDNSUDPSize, r.rcode, false); err != nil {
			return nil, err
		}
		if err := b.OPTResource(oh, dnsmessage.OPTResource{}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func add(b *dnsmessage.Builder, r dnsmessage.Resource) error {
	switch body := r.Body.(type) {
	case *dnsmessage.AResource:
		return b.AResource(r.Header, *body)
	case *dnsmessage.SOAResource:
		return b.SOAResource(r.Header, *body)
	case *dnsmessage.NSResource:
		return b.NSResource(r.Header, *body)
	}
	return dnsError("unsupported record type")
}
