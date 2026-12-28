// Package join implements "join by approval" (DESIGN.md §12): a new node
// asks the main node to join without a join token, both sides show a
// 6-digit code, and an admin on the main node approves the request whose
// code the new node shows.
//
// The code is a short authentication string over the whole exchange,
// including the SHA-256 of the TLS certificate the agent saw. Both nonces
// are committed to before either is revealed (agent commits, server
// commits, agent reveals, server reveals), so neither side can choose its
// nonce after seeing the other's: a fake main node or a relay in the middle
// can make the agent's code and the main node's code match only by luck
// (1 in 10^6 per attempt), and every attempt is a request the main node
// rate-limits, logs and lists.
//
// This file holds the pure protocol (nonces, commitments, code); session.go
// the agent side over HTTPS; the server side lives in internal/server.
package join

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"strings"
)

// NonceLen is the length of both nonces in bytes.
const NonceLen = 32

// Domain-separation labels (the trailing digit is the protocol version).
const (
	labelAgentCommit  = "localdns-join-v1 agent-commit"
	labelServerCommit = "localdns-join-v1 server-commit"
	labelCode         = "localdns-join-v1 code"
)

// NewNonce returns NonceLen random bytes.
func NewNonce() []byte {
	b := make([]byte, NonceLen)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return b
}

// AgentCommit is the agent's commitment to its nonce: SHA-256(label || nonce).
func AgentCommit(nonce []byte) []byte { return commit(labelAgentCommit, nonce) }

// ServerCommit is the server's commitment to its nonce.
func ServerCommit(nonce []byte) []byte { return commit(labelServerCommit, nonce) }

func commit(label string, nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(nonce)
	return h.Sum(nil)
}

// CheckAgentCommit reports whether nonce opens the agent commitment c.
func CheckAgentCommit(c, nonce []byte) bool {
	return len(nonce) == NonceLen && subtle.ConstantTimeCompare(c, AgentCommit(nonce)) == 1
}

// CheckServerCommit reports whether nonce opens the server commitment c.
func CheckServerCommit(c, nonce []byte) bool {
	return len(nonce) == NonceLen && subtle.ConstantTimeCompare(c, ServerCommit(nonce)) == 1
}

// Transcript is everything the code is computed over. Both sides fill it
// from their own view: the agent with the certificate it saw on its TLS
// connection, the server with its own certificate.
type Transcript struct {
	CertSHA256    []byte // SHA-256 of the server's leaf certificate (DER), all 32 bytes
	RequestID     string
	NodeID        string
	Hostname      string
	RequestedName string
	OS            string
	AgentCommit   []byte
	ServerCommit  []byte
	AgentNonce    []byte
	ServerNonce   []byte
}

// CodeDigits is the length of a code.
const CodeDigits = 6

// Code returns the 6-digit code: the first 32 bits of SHA-256 over the
// length-prefixed transcript fields, modulo 10^6, zero-padded. (2^32 is not
// a multiple of 10^6; the bias is below 1 part in 4000.)
func (t Transcript) Code() string {
	h := sha256.New()
	h.Write([]byte(labelCode))
	for _, f := range [][]byte{
		t.CertSHA256, []byte(t.RequestID), []byte(t.NodeID), []byte(t.Hostname),
		[]byte(t.RequestedName), []byte(t.OS),
		t.AgentCommit, t.ServerCommit, t.AgentNonce, t.ServerNonce,
	} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(f)))
		h.Write(l[:])
		h.Write(f)
	}
	sum := h.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[:4])%1_000_000)
}

// FormatCode renders a code for people: "482913" → "482-913".
func FormatCode(code string) string {
	if len(code) != CodeDigits {
		return code
	}
	return code[:3] + "-" + code[3:]
}

// NormalizeCode accepts what an admin types ("482913", "482-913",
// "482 913") and returns the 6 digits, or false.
func NormalizeCode(s string) (string, bool) {
	s = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) != CodeDigits {
		return "", false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return s, true
}

// CertSHA256 returns the full SHA-256 of a DER certificate.
func CertSHA256(der []byte) []byte {
	sum := sha256.Sum256(der)
	return sum[:]
}

