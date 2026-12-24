package agent

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
)

// DNSService is the local DNS responder (DESIGN.md §8) as the agent sees it.
// The implementation lives in internal/dnsserver; the agent only starts it,
// stops it and reports its status, so this package does not depend on it.
type DNSService interface {
	// Serve answers queries until ctx is cancelled or Close is called. It
	// returns nil on a clean stop.
	Serve(ctx context.Context) error
	// Close stops the service and releases its sockets.
	Close() error
	// Status reports the listener and its counters.
	Status() DNSStatus
}

// DNSFactory creates the DNS responder for the agent's name table. Agent.New
// calls it after loading the cached map, so names answer from the cache
// before the main node is reached. A bind failure makes New fail.
type DNSFactory func(listen string, src Source) (DNSService, error)

// DNSStatus is the responder's part of status.json.
type DNSStatus struct {
	Listen   string `json:"listen"`          // bound address (UDP and TCP)
	Up       bool   `json:"up"`              // serving queries
	Error    string `json:"error,omitempty"` // why it stopped, if it failed
	Queries  uint64 `json:"queries"`         // requests received (UDP + TCP)
	Answered uint64 `json:"answered"`        // NOERROR (with or without records)
	NXDomain uint64 `json:"nxdomain"`        // unknown names under the suffix
	Refused  uint64 `json:"refused"`         // names outside the suffix
	Errors   uint64 `json:"errors"`          // FORMERR, NOTIMP, SERVFAIL, BADVERS
	Dropped  uint64 `json:"dropped"`         // unparseable or oversized, not answered
}

// DefaultListen is the platform's responder address (DESIGN.md §8).
func DefaultListen() string {
	if runtime.GOOS == "darwin" {
		// Only 127.0.0.1 exists on macOS without adding an alias.
		return "127.0.0.1:5335"
	}
	// All of 127/8 works on Linux; avoids systemd-resolved's 127.0.0.53/54.
	return "127.0.0.153:53"
}

// ValidateListen checks a responder address: an IP literal on loopback with
// an explicit port. The responder must never be reachable from the LAN.
func ValidateListen(listen string) error {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("listen: %q is not IP:port (e.g. %q)", listen, DefaultListen())
	}
	if !ap.Addr().Unmap().IsLoopback() {
		return fmt.Errorf("listen: %s is not a loopback address; the DNS responder only listens on loopback (127.0.0.0/8 or ::1)", ap.Addr())
	}
	return nil
}
