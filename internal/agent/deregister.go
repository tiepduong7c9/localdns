package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/tiepduong7c9/localdns/internal/client"
	"github.com/tiepduong7c9/localdns/internal/token"
)

// ServerAddr adds the default API port to a configured server address.
func ServerAddr(server string) string { return withDefaultPort(server) }

// Deregister removes this node from the main node (DELETE /v1/nodes/self,
// used by uninstall) and forgets the node key in agent.json. It returns
// registered=false if the node holds no key (nothing to do).
func Deregister(ctx context.Context, cfg Config) (registered bool, err error) {
	path := filepath.Join(cfg.StateDir, StateFile)
	st, err := loadState(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && st.NodeKey == "") {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	jt, err := token.Parse(cfg.JoinToken, token.Join)
	if err != nil {
		return true, err
	}
	server := cfg.Server
	if server == "" {
		server = st.Server
	}
	if server == "" {
		return true, ErrNoServer
	}
	c := client.New(withDefaultPort(server), jt.Fingerprint, st.NodeKey)
	if err := c.Deregister(ctx); err != nil {
		var e *client.Error
		if !errors.As(err, &e) || e.Status != 401 { // 401: the server already forgot it
			return true, err
		}
	}
	st.NodeKey = ""
	return true, saveState(path, st)
}
