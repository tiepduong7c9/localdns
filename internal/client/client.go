// Package client talks to the main node's HTTPS API, pinning its
// self-signed certificate by fingerprint.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/tiepduong7c9/localdns/internal/api"
	"github.com/tiepduong7c9/localdns/internal/certs"
)

// Client is an API client. The zero value is not usable; use New.
type Client struct {
	base  string
	token string
	hc    *http.Client
}

// New returns a client for server ("host" or "host:port"; default port
// 7053) that accepts only a certificate with fingerprint fp and sends token
// as bearer token.
func New(server string, fp []byte, tok string) *Client {
	return NewTLS(server, certs.PinnedClientConfig(fp), tok)
}

// NewTLS is New with a caller-made TLS config (join by approval: trust on
// first use, certs.TOFU).
func NewTLS(server string, tc *tls.Config, tok string) *Client {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, strconv.Itoa(api.DefaultPort))
	}
	tr := &http.Transport{
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     2 * time.Minute,
		ForceAttemptHTTP2:   true,
	}
	return &Client{base: "https://" + server, token: tok, hc: &http.Client{Transport: tr}}
}

// WithToken returns a copy of c that sends a different token (same connection pool).
func (c *Client) WithToken(tok string) *Client {
	c2 := *c
	c2.token = tok
	return &c2
}

// Error is a non-2xx API response.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("server returned %d", e.Status)
	}
	return fmt.Sprintf("%s (%d %s)", e.Message, e.Status, e.Code)
}

// do sends a request. out may be nil. It returns the HTTP status.
func (c *Client) do(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified || resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		var e api.Error
		json.Unmarshal(data, &e)
		return resp.StatusCode, &Error{Status: resp.StatusCode, Code: e.Code, Message: e.Error}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// Health calls GET /v1/health.
func (c *Client) Health(ctx context.Context) (api.Health, error) {
	var h api.Health
	_, err := c.do(ctx, "GET", "/v1/health", nil, &h)
	return h, err
}

// Register calls POST /v1/register (client token = join token).
func (c *Client) Register(ctx context.Context, req api.RegisterRequest) (api.RegisterResponse, error) {
	var res api.RegisterResponse
	_, err := c.do(ctx, "POST", "/v1/register", req, &res)
	return res, err
}

// Heartbeat calls POST /v1/heartbeat (client token = node key).
func (c *Client) Heartbeat(ctx context.Context, req api.HeartbeatRequest) (api.HeartbeatResponse, error) {
	var res api.HeartbeatResponse
	_, err := c.do(ctx, "POST", "/v1/heartbeat", req, &res)
	return res, err
}

// Map long-polls GET /v1/map. It returns nil, nil if nothing changed within wait.
func (c *Client) Map(ctx context.Context, epoch string, since int64, wait time.Duration) (*api.Map, error) {
	q := url.Values{}
	q.Set("epoch", epoch)
	q.Set("since", strconv.FormatInt(since, 10))
	q.Set("wait", strconv.Itoa(int(wait/time.Second)))
	var m api.Map
	status, err := c.do(ctx, "GET", "/v1/map?"+q.Encode(), nil, &m)
	if err != nil || status == http.StatusNotModified {
		return nil, err
	}
	return &m, nil
}

// Deregister calls DELETE /v1/nodes/self.
func (c *Client) Deregister(ctx context.Context) error {
	_, err := c.do(ctx, "DELETE", "/v1/nodes/self", nil, nil)
	return err
}

// Status calls GET /v1/admin/status.
func (c *Client) Status(ctx context.Context) (api.Status, error) {
	var st api.Status
	_, err := c.do(ctx, "GET", "/v1/admin/status", nil, &st)
	return st, err
}

// Nodes calls GET /v1/admin/nodes.
func (c *Client) Nodes(ctx context.Context) ([]api.NodeInfo, error) {
	var ns []api.NodeInfo
	_, err := c.do(ctx, "GET", "/v1/admin/nodes", nil, &ns)
	return ns, err
}

// RenameNode calls PATCH /v1/admin/nodes/{ref}; ref is a node ID or name.
func (c *Client) RenameNode(ctx context.Context, ref, name string) (api.NodeInfo, error) {
	var n api.NodeInfo
	_, err := c.do(ctx, "PATCH", "/v1/admin/nodes/"+url.PathEscape(ref), api.RenameNodeRequest{Name: name}, &n)
	return n, err
}

// DeleteNode calls DELETE /v1/admin/nodes/{ref}.
func (c *Client) DeleteNode(ctx context.Context, ref string) error {
	_, err := c.do(ctx, "DELETE", "/v1/admin/nodes/"+url.PathEscape(ref), nil, nil)
	return err
}

// Names calls GET /v1/admin/names.
func (c *Client) Names(ctx context.Context) ([]api.NameInfo, error) {
	var ns []api.NameInfo
	_, err := c.do(ctx, "GET", "/v1/admin/names", nil, &ns)
	return ns, err
}

// PutName calls PUT /v1/admin/names/{name}.
func (c *Client) PutName(ctx context.Context, name string, ip netip.Addr, comment string, force bool) (api.PutNameResponse, error) {
	path := "/v1/admin/names/" + url.PathEscape(name)
	if force {
		path += "?force=1"
	}
	var res api.PutNameResponse
	_, err := c.do(ctx, "PUT", path, api.PutNameRequest{IP: ip, Comment: comment}, &res)
	return res, err
}

// DeleteName calls DELETE /v1/admin/names/{name}.
func (c *Client) DeleteName(ctx context.Context, name string) error {
	_, err := c.do(ctx, "DELETE", "/v1/admin/names/"+url.PathEscape(name), nil, nil)
	return err
}

// JoinToken calls GET /v1/admin/join-token.
func (c *Client) JoinToken(ctx context.Context) (string, error) {
	var t api.JoinToken
	_, err := c.do(ctx, "GET", "/v1/admin/join-token", nil, &t)
	return t.JoinToken, err
}

// RotateJoinToken calls POST /v1/admin/join-token.
func (c *Client) RotateJoinToken(ctx context.Context) (string, error) {
	var t api.JoinToken
	_, err := c.do(ctx, "POST", "/v1/admin/join-token", nil, &t)
	return t.JoinToken, err
}

// JoinStart calls POST /v1/join (no token).
func (c *Client) JoinStart(ctx context.Context, req api.JoinRequest) (api.JoinStarted, error) {
	var res api.JoinStarted
	_, err := c.do(ctx, "POST", "/v1/join", req, &res)
	return res, err
}

// JoinReveal calls POST /v1/join/reveal (client token = request ID).
func (c *Client) JoinReveal(ctx context.Context, req api.JoinReveal) (api.JoinRevealed, error) {
	var res api.JoinRevealed
	_, err := c.do(ctx, "POST", "/v1/join/reveal", req, &res)
	return res, err
}

// JoinStatus long-polls GET /v1/join/status (client token = request ID).
func (c *Client) JoinStatus(ctx context.Context, wait time.Duration) (api.JoinStatus, error) {
	var res api.JoinStatus
	_, err := c.do(ctx, "GET", "/v1/join/status?wait="+strconv.Itoa(int(wait/time.Second)), nil, &res)
	return res, err
}

// JoinCancel calls DELETE /v1/join (client token = request ID).
func (c *Client) JoinCancel(ctx context.Context) error {
	_, err := c.do(ctx, "DELETE", "/v1/join", nil, nil)
	return err
}

// Joins calls GET /v1/admin/joins.
func (c *Client) Joins(ctx context.Context) ([]api.PendingJoin, error) {
	var js []api.PendingJoin
	_, err := c.do(ctx, "GET", "/v1/admin/joins", nil, &js)
	return js, err
}

// ApproveJoin calls POST /v1/admin/joins/{code}/approve.
func (c *Client) ApproveJoin(ctx context.Context, code, name string) (api.ApproveResponse, error) {
	var res api.ApproveResponse
	_, err := c.do(ctx, "POST", "/v1/admin/joins/"+url.PathEscape(code)+"/approve", api.ApproveRequest{Name: name}, &res)
	return res, err
}

// DenyJoin calls POST /v1/admin/joins/{code}/deny.
func (c *Client) DenyJoin(ctx context.Context, code string) error {
	_, err := c.do(ctx, "POST", "/v1/admin/joins/"+url.PathEscape(code)+"/deny", nil, nil)
	return err
}
