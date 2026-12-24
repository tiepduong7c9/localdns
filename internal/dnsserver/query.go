package dnsserver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Response is the result of Query.
type Response struct {
	Msg   dnsmessage.Message
	Proto string // "udp" or "tcp"
	RTT   time.Duration
}

// Query sends one question to the DNS server at addr and returns its
// response. It uses UDP and retries over TCP if the answer is truncated;
// tcp = true uses TCP only. Used by `localdns resolve` to talk to the
// agent's responder directly, bypassing the OS resolver.
func Query(ctx context.Context, addr, name string, qtype dnsmessage.Type, tcp bool) (*Response, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qn, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, fmt.Errorf("bad name %q: %w", name, err)
	}
	q := dnsmessage.Question{Name: qn, Type: qtype, Class: dnsmessage.ClassINET}
	if !tcp {
		r, err := exchange(ctx, "udp", addr, q)
		if err != nil || !r.Msg.Truncated {
			return r, err
		}
	}
	return exchange(ctx, "tcp", addr, q)
}

func exchange(ctx context.Context, proto, addr string, q dnsmessage.Question) (*Response, error) {
	id := uint16(rand.Uint32())
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	b.StartQuestions()
	b.Question(q)
	b.StartAdditionals()
	var opt dnsmessage.ResourceHeader
	opt.SetEDNS0(EDNSUDPSize, dnsmessage.RCodeSuccess, false)
	b.OPTResource(opt, dnsmessage.OPTResource{})
	req, err := b.Finish()
	if err != nil {
		return nil, err
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
	}
	start := time.Now()
	var d net.Dialer
	c, err := d.DialContext(ctx, proto, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	var raw []byte
	if proto == "tcp" {
		out := binary.BigEndian.AppendUint16(nil, uint16(len(req)))
		if _, err := c.Write(append(out, req...)); err != nil {
			return nil, err
		}
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return nil, err
		}
		raw = make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, raw); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write(req); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for { // skip stray packets that are not our answer
			n, err := c.Read(buf)
			if err != nil {
				return nil, err
			}
			if n >= 2 && binary.BigEndian.Uint16(buf) == id {
				raw = buf[:n]
				break
			}
		}
	}
	rtt := time.Since(start)
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return nil, fmt.Errorf("bad response: %w", err)
	}
	if m.ID != id || !m.Response {
		return nil, errors.New("bad response: wrong ID or not a response")
	}
	if len(m.Questions) > 0 && !strings.EqualFold(m.Questions[0].Name.String(), q.Name.String()) {
		return nil, errors.New("bad response: question does not match")
	}
	return &Response{Msg: m, Proto: proto, RTT: rtt}, nil
}
