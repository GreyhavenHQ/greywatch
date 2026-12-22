// Package ctl is the daemon's local control API (internal/ee/ctlapi) on a
// Unix socket (root:greywatch 0660). Read-only verbs are open to socket
// members; mutating verbs require uid 0 (checked with SO_PEERCRED).
// greywatchctl is the client.
package ctl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/ctlapi"
)

// Handlers are the daemon operations the API exposes.
type Handlers = ctlapi.Handlers

// Group is the Unix group granted read access to the socket.
const Group = "greywatch"

// Server serves the API on a Unix socket.
type Server struct {
	Socket string
	H      Handlers
	api    *ctlapi.Server
}

// Start binds the socket and serves in the background.
func (s *Server) Start() error {
	if err := os.MkdirAll(filepath.Dir(s.Socket), 0o755); err != nil { //nolint:gosec // /run/greywatch must be traversable; the socket itself is 0660
		return err
	}
	_ = os.Remove(s.Socket)
	ln, err := net.Listen("unix", s.Socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.Socket, 0o660); err != nil { //nolint:gosec // group read access is the point (greywatch group)
		_ = ln.Close()
		return err
	}
	if g, err := user.LookupGroup(Group); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			_ = os.Chown(s.Socket, 0, gid)
		}
	}
	s.api = &ctlapi.Server{
		Listener: ln, Where: "socket at " + s.Socket, H: s.H,
		AdminRequired: "this operation requires root",
		Peer: func(c net.Conn) ctlapi.Peer {
			uid := peerUID(c)
			p := ctlapi.Peer{Admin: uid == 0, Desc: fmt.Sprintf("uid %d", uid)}
			if uid >= 0 {
				p.User = strconv.Itoa(uid)
			}
			return p
		},
	}
	s.api.Start()
	return nil
}

// Stop closes the listener and removes the socket.
func (s *Server) Stop() {
	if s.api != nil {
		s.api.Stop()
	}
	_ = os.Remove(s.Socket)
}

// Client talks to the socket.
type Client struct {
	Socket string
}

func (c Client) api() ctlapi.Client {
	return ctlapi.Client{
		Service: "greywatchd",
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
		},
		DescribeDialErr: func(err error) error { return describeDialErr(c.Socket, err) },
	}
}

// Get performs GET path and returns the JSON body.
func (c Client) Get(path string) ([]byte, error) { return c.api().Get(path) }

// Post performs POST path with a JSON body.
func (c Client) Post(path string, body []byte) ([]byte, error) { return c.api().Post(path, body) }

func describeDialErr(socket string, err error) error {
	if _, statErr := os.Stat(socket); statErr != nil {
		return fmt.Errorf("greywatchd is not running (no socket at %s): %w", socket, err)
	}
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("permission denied on %s (run as root or join the %s group)", socket, Group)
	}
	return err
}
