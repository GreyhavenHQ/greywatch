// Package attribution holds the types the endpoints use to map an intercepted
// TCP flow back to the process that opened it. The backends are per platform
// (ee/linux/internal/attrib: sock_diag / eBPF); internal/ee/netcap consumes them.
package attribution

import (
	"net/netip"
	"time"
)

// Result is the owning process of a flow.
type Result struct {
	PID int
	// StartTime is the process start time in the platform's units (Linux:
	// clock ticks since boot) when the backend
	// recorded it with the connection, which rules out a reused pid. 0 when
	// unknown.
	StartTime uint64
	// StillValid, when set, re-checks the owner after the identity has been
	// resolved (the socket may have changed hands meanwhile).
	StillValid func() bool
	// NoProcess, on a lookup that found no owner: the flow's socket exists,
	// belongs to uid 0 and no process has it open (Linux: a socket of the
	// kernel, such as a WireGuard tunnel). There is no process to attribute.
	NoProcess bool

	// Diagnostics (Linux backends).
	UID       uint32
	Inode     uint64
	Elapsed   time.Duration
	FullScans int // full /proc scans
}

// Resolver resolves a client socket to its owning process.
type Resolver interface {
	// Lookup resolves the client side of a flow: src is the client's local
	// address (the proxy's RemoteAddr), dst the ORIGINAL destination (before
	// redirect). ok is false when the socket or its owner can't be found.
	Lookup(src, dst netip.AddrPort) (Result, bool)
	// Name identifies the backend for status output.
	Name() string
}
