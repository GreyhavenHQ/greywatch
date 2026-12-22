// Package netcap is the Linux plumbing of the shared transparent proxy
// (internal/ee/netcap): nftables redirects locally originated TCP to a
// loopback listener, SO_ORIGINAL_DST and conntrack recover the original
// tuple, the attrib backends find the owning socket and proc identifies the
// process. The daemon's own upstream sockets are marked (sockmark) so the
// redirect skips them. UDP to port 443 (QUIC) goes through a packet queue
// (nfnetlink_queue) to the shared capture's UDP flows: nft.go, udpflows.go
// and udp_linux.go.
package netcap

import (
	"time"

	"github.com/GreyhavenHQ/greywatch/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/sockmark"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

type (
	// Capture is the shared capture, with the nftables platform.
	Capture = core.Capture
	// Options configures a Capture.
	Options = core.Options
	// Sink receives net events and HTTP transactions.
	Sink = core.Sink
	// State is the capture's health for status output.
	State = core.State
)

// New builds a Capture that redirects with nftables once started. Upstream
// connections use marked sockets unless opts.Dialer says otherwise.
func New(opts Options, resolver attrib.Resolver, ident *proc.Resolver, sink Sink) (*Capture, error) {
	if opts.Dialer == nil {
		opts.Dialer = sockmark.DialContext
	}
	if opts.UDPSocketControl == nil {
		opts.UDPSocketControl = sockmark.Control
	}
	return core.New(opts, resolver, procs{ident}, newPlatform(resolver), sink)
}

// procs identifies processes through /proc.
type procs struct{ ident *proc.Resolver }

func (procs) Stat(pid int) (uint64, error) {
	info, err := proc.Stat(pid)
	return info.StartTime, err
}

func (procs) SessionID(pid int, start uint64) string { return proc.SessionID(pid, start) }

// StartedAfter: the Linux backends report the current owner and re-check it
// (attribution.Result.StillValid) rather than a start time.
func (procs) StartedAfter(uint64, time.Time) bool { return false }

func (p procs) Resolve(pid int) (engine.Identity, bool) { return p.ident.Resolve(pid) }
