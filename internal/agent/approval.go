package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// ErrNotJoined is returned for a config without join_token on a machine
// that has not joined by approval.
var ErrNotJoined = errors.New("no join_token, and this machine has not joined by approval: run `sudo localdns install` in a terminal (it asks the main node for approval), or set join_token")

// pinFor returns the server certificate fingerprint to pin: the join
// token's, else the one saved when the node joined by approval (which
// needs the node key too: without a token the agent cannot register again).
func pinFor(cfg Config, st persisted) ([]byte, error) {
	if cfg.JoinToken != "" {
		jt, err := token.Parse(cfg.JoinToken, token.Join)
		if err != nil {
			return nil, fmt.Errorf("join_token: %w", err)
		}
		return jt.Fingerprint, nil
	}
	if st.PinnedFP == "" || st.NodeKey == "" {
		return nil, ErrNotJoined
	}
	fp, err := token.ParseFingerprint(st.PinnedFP)
	if err != nil {
		return nil, fmt.Errorf("agent.json pinned_fp: %w", err)
	}
	return fp, nil
}

// Identity reads agent.json in stateDir. It returns the node ID (a new one
// if there is no agent.json yet; not saved) and whether the node already
// joined by approval (it holds a node key and a pinned certificate), so
// install does not ask for approval again on an upgrade.
func Identity(stateDir string) (nodeID string, approved bool, err error) {
	st, err := loadState(filepath.Join(stateDir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return newNodeID(), false, nil
	}
	if err != nil {
		return "", false, err
	}
	return st.NodeID, st.NodeKey != "" && st.PinnedFP != "", nil
}

// Approval is the result of a join by approval (DESIGN.md §18).
type Approval struct {
	NodeID        string
	Server        string // main node address the exchange used (host:port)
	Pin           []byte // fingerprint of the certificate the approved exchange ran over
	RequestedName string // `name` from agent.conf
	Register      api.RegisterResponse
}

// SaveApproval writes agent.json for a node that joined by approval: node
// ID, node key and the pinned certificate. The agent then starts without
// a join token.
func SaveApproval(stateDir string, ap Approval) error {
	if len(ap.Pin) != token.FingerprintLen {
		return errors.New("approval: bad certificate fingerprint")
	}
	if _, err := token.Parse(ap.Register.NodeKey, token.Node); err != nil {
		return fmt.Errorf("approval: node key: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return err
	}
	fp := token.FormatFingerprint(ap.Pin)
	st := persisted{
		Format: stateFormat, NodeID: ap.NodeID, NodeKey: ap.Register.NodeKey,
		Server: withDefaultPort(ap.Server), ServerFP: fp, PinnedFP: fp, RequestedName: ap.RequestedName,
		Name: ap.Register.Name, Preferred: ap.Register.Preferred, MainNode: ap.Register.MainNode,
	}
	if ap.Register.MainNode && ap.Register.IP.IsValid() {
		st.MainIP = ap.Register.IP.String()
	}
	if len(st.NodeID) != 32 {
		return errors.New("approval: bad node ID")
	}
	return saveState(filepath.Join(stateDir, StateFile), st)
}
