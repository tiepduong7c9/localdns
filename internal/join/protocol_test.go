package join

import (
	"bytes"
	"regexp"
	"testing"
)

func testTranscript() Transcript {
	nA, nS := bytes.Repeat([]byte{1}, NonceLen), bytes.Repeat([]byte{2}, NonceLen)
	return Transcript{
		CertSHA256: CertSHA256([]byte("cert")), RequestID: "req", NodeID: "0123456789abcdef0123456789abcdef",
		Hostname: "fedora-vm", RequestedName: "fedora", OS: "linux",
		AgentCommit: AgentCommit(nA), ServerCommit: ServerCommit(nS), AgentNonce: nA, ServerNonce: nS,
	}
}

func TestCodeFormat(t *testing.T) {
	tr := testTranscript()
	c := tr.Code()
	if !regexp.MustCompile(`^[0-9]{6}$`).MatchString(c) {
		t.Fatalf("code %q is not 6 digits", c)
	}
	if tr.Code() != c {
		t.Fatal("code is not deterministic")
	}
	if FormatCode("482913") != "482-913" || FormatCode("12") != "12" {
		t.Error("FormatCode")
	}
	for in, want := range map[string]string{"482913": "482913", "482-913": "482913", " 482 913 ": "482913"} {
		if got, ok := NormalizeCode(in); !ok || got != want {
			t.Errorf("NormalizeCode(%q) = %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "48291", "4829134", "48291a", "482_913"} {
		if _, ok := NormalizeCode(bad); ok {
			t.Errorf("NormalizeCode(%q) accepted", bad)
		}
	}
}

// Every transcript field changes the code; in particular the certificate,
// so a relay with its own certificate cannot pass both sides the same
// values and get the same code.
func TestCodeCoversEveryField(t *testing.T) {
	base := testTranscript()
	edits := map[string]func(*Transcript){
		"cert":          func(t *Transcript) { t.CertSHA256 = CertSHA256([]byte("other cert")) },
		"request id":    func(t *Transcript) { t.RequestID = "req2" },
		"node id":       func(t *Transcript) { t.NodeID = "f123456789abcdef0123456789abcdef" },
		"hostname":      func(t *Transcript) { t.Hostname = "fedora-vm2" },
		"name":          func(t *Transcript) { t.RequestedName = "x" },
		"os":            func(t *Transcript) { t.OS = "darwin" },
		"agent commit":  func(t *Transcript) { t.AgentCommit = AgentCommit(bytes.Repeat([]byte{3}, NonceLen)) },
		"server commit": func(t *Transcript) { t.ServerCommit = ServerCommit(bytes.Repeat([]byte{3}, NonceLen)) },
		"agent nonce":   func(t *Transcript) { t.AgentNonce = bytes.Repeat([]byte{4}, NonceLen) },
		"server nonce":  func(t *Transcript) { t.ServerNonce = bytes.Repeat([]byte{5}, NonceLen) },
	}
	// (A chance collision of two codes has probability 1e-6 per edit.)
	for name, edit := range edits {
		tr := base
		edit(&tr)
		if tr.Code() == base.Code() {
			t.Errorf("changing the %s did not change the code", name)
		}
	}
	// Length prefixes: moving a byte between adjacent fields changes the code.
	a, b := base, base
	a.Hostname, a.RequestedName = "ab", "c"
	b.Hostname, b.RequestedName = "a", "bc"
	if a.Code() == b.Code() {
		t.Error("field boundaries are ambiguous")
	}
}

func TestCommitments(t *testing.T) {
	n := NewNonce()
	if len(n) != NonceLen || bytes.Equal(n, NewNonce()) {
		t.Fatal("nonces")
	}
	if !CheckAgentCommit(AgentCommit(n), n) || !CheckServerCommit(ServerCommit(n), n) {
		t.Fatal("a commitment does not open with its nonce")
	}
	// Domain separation: an agent commitment is not a server commitment.
	if bytes.Equal(AgentCommit(n), ServerCommit(n)) || CheckServerCommit(AgentCommit(n), n) {
		t.Fatal("agent and server commitments are interchangeable")
	}
	other := NewNonce()
	if CheckAgentCommit(AgentCommit(n), other) || CheckServerCommit(ServerCommit(n), other) {
		t.Fatal("a commitment opens with another nonce")
	}
	if CheckAgentCommit(AgentCommit(n), n[:16]) || CheckAgentCommit(AgentCommit(nil), nil) {
		t.Fatal("short nonces accepted")
	}
}
