// Package discovery finds the main node on the LAN by UDP broadcast
// (DESIGN.md §7). The server side is Responder; the agent side is Locator
// (an agent.Locator) built on Probe.
//
// Wire format: an 8-byte header followed by a JSON payload, at most
// MaxPacket bytes in total.
//
//	0      4        5       6        8
//	+------+--------+-------+--------+--------------+
//	|"LDNS"| ver=1  | type  | 0x0000 | JSON payload |
//	+------+--------+-------+--------+--------------+
//
// A reply is never larger than the query it answers (queries are padded),
// so the responder cannot be used as a traffic amplifier.
package discovery

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// Protocol constants.
const (
	DefaultPort = 7054
	Magic       = "LDNS"
	Version     = 1 // header version this build speaks
	HeaderLen   = 8
	MaxPacket   = 512 // header + payload
	// QuerySize is the size every query is padded to. The responder never
	// sends more bytes than it received, so a padded query leaves room for
	// any reply.
	QuerySize = MaxPacket

	TypeQuery = 1
	TypeReply = 2

	nonceLen = 16 // bytes; hex in JSON
)

// Query is the payload of a query packet.
type Query struct {
	Nonce string `json:"nonce"`          // 16 random bytes, hex
	Want  []int  `json:"want,omitempty"` // header versions the sender understands
	Pad   string `json:"pad,omitempty"`  // padding up to QuerySize; ignored
}

// Reply is the payload of a reply packet.
type Reply struct {
	Nonce  string `json:"nonce"`          // echoed from the query
	API    string `json:"api"`            // "ip:port" of the HTTPS API
	FP     string `json:"fp"`             // certificate fingerprint (token.FormatFingerprint)
	Suffix string `json:"suffix"`         // DNS suffix, e.g. "lan"
	Epoch  string `json:"epoch"`          // registry epoch (identifies the state)
	Ver    []int  `json:"ver"`            // header versions the server answers
	Host   string `json:"host,omitempty"` // server hostname, for display only
}

// Errors returned by Decode. The responder drops such packets silently.
var (
	ErrShort    = errors.New("packet too short")
	ErrLong     = errors.New("packet too long")
	ErrMagic    = errors.New("bad magic")
	ErrVersion  = errors.New("unsupported version")
	ErrType     = errors.New("unexpected packet type")
	ErrPayload  = errors.New("bad payload")
	ErrTooLarge = errors.New("encoded packet exceeds the size limit")
)

// NewNonce returns a random nonce in its wire form.
func NewNonce(random []byte) string { return hex.EncodeToString(random) }

func validNonce(s string) bool {
	if len(s) != 2*nonceLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

func header(typ byte) []byte {
	h := make([]byte, HeaderLen, MaxPacket)
	copy(h, Magic)
	h[4] = Version
	h[5] = typ
	return h
}

// EncodeQuery builds a query packet padded to exactly QuerySize bytes.
func EncodeQuery(q Query) ([]byte, error) {
	if !validNonce(q.Nonce) {
		return nil, fmt.Errorf("%w: nonce must be %d hex bytes", ErrPayload, nonceLen)
	}
	if len(q.Want) == 0 {
		q.Want = []int{Version}
	}
	q.Pad = ""
	body, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	// `,"pad":""` costs 9 bytes; fill the rest with dots.
	room := QuerySize - HeaderLen - len(body) - len(`,"pad":""`)
	if room < 0 {
		return nil, ErrTooLarge
	}
	q.Pad = strings.Repeat(".", room)
	if body, err = json.Marshal(q); err != nil {
		return nil, err
	}
	pkt := append(header(TypeQuery), body...)
	if len(pkt) != QuerySize {
		return nil, fmt.Errorf("internal: query is %d bytes, want %d", len(pkt), QuerySize)
	}
	return pkt, nil
}

// EncodeReply builds a reply packet (not padded).
func EncodeReply(r Reply) ([]byte, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	pkt := append(header(TypeReply), body...)
	if len(pkt) > MaxPacket {
		return nil, ErrTooLarge
	}
	return pkt, nil
}

// Decode checks the header and returns the packet type and the JSON payload.
// Packets with unknown magic or a header version this build does not speak
// are rejected (forward compatibility: a breaking change bumps the version).
// The two reserved bytes are ignored.
func Decode(pkt []byte) (typ byte, payload []byte, err error) {
	switch {
	case len(pkt) < HeaderLen+2: // the smallest JSON object is "{}"
		return 0, nil, ErrShort
	case len(pkt) > MaxPacket:
		return 0, nil, ErrLong
	case !bytes.Equal(pkt[:4], []byte(Magic)):
		return 0, nil, ErrMagic
	case pkt[4] != Version:
		return 0, nil, ErrVersion
	}
	typ = pkt[5]
	if typ != TypeQuery && typ != TypeReply {
		return 0, nil, ErrType
	}
	return typ, pkt[HeaderLen:], nil
}

// strictJSON decodes one JSON object and rejects trailing data. Unknown
// fields are allowed (new fields may be added without a version bump).
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data", ErrPayload)
	}
	return nil
}

// ParseQuery decodes and validates a query packet.
func ParseQuery(pkt []byte) (Query, error) {
	var q Query
	typ, body, err := Decode(pkt)
	if err != nil {
		return q, err
	}
	if typ != TypeQuery {
		return q, ErrType
	}
	if err := strictJSON(body, &q); err != nil {
		return q, err
	}
	if !validNonce(q.Nonce) {
		return q, fmt.Errorf("%w: bad nonce", ErrPayload)
	}
	if len(q.Want) > 0 && !containsInt(q.Want, Version) {
		return q, ErrVersion
	}
	return q, nil
}

// ParseReply decodes and validates a reply packet. It checks the shape of
// every field but proves nothing: the caller must check the nonce, and must
// verify the server over pinned TLS before trusting it.
func ParseReply(pkt []byte) (Reply, error) {
	var r Reply
	typ, body, err := Decode(pkt)
	if err != nil {
		return r, err
	}
	if typ != TypeReply {
		return r, ErrType
	}
	if err := strictJSON(body, &r); err != nil {
		return r, err
	}
	if !validNonce(r.Nonce) {
		return r, fmt.Errorf("%w: bad nonce", ErrPayload)
	}
	ap, err := netip.ParseAddrPort(r.API)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 || !usableUnicast(ap.Addr()) && !ap.Addr().IsLoopback() {
		return r, fmt.Errorf("%w: bad api address %q", ErrPayload, r.API)
	}
	if r.FP == "" || len(r.FP) > 64 {
		return r, fmt.Errorf("%w: bad fingerprint", ErrPayload)
	}
	return r, nil
}

// usableUnicast reports whether ip is a unicast IPv4 address a packet can
// be sent to (not unspecified, loopback, multicast or the limited broadcast).
func usableUnicast(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
