// Package attrib maps an intercepted TCP flow back to the process that opened
// it. The proxy accepts a redirected connection and knows the client's
// (source, original destination) 4-tuple; the kernel knows which socket owns
// that tuple and which process owns the socket. Backends:
//
//   - sockdiag: NETLINK_SOCK_DIAG exact lookup → socket inode → /proc/*/fd scan.
//     Works as root; reports a unique current owner, not historical ownership.
//   - ebpf: cgroup connect hooks capture the socket owner; sock_ops records
//     the full tuple after source-port allocation. Map misses can use sockdiag.
//
// UDP flows (QUIC) use UDPResolver.
package attrib

import (
	"net/netip"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/attribution"
)

// Result is the owning process of a flow.
type Result = attribution.Result

// Resolver resolves a client socket to its owning process.
type Resolver = attribution.Resolver

// UDPResolver is the Resolver extension for diverted UDP flows (QUIC): src
// is the client's address and dst the server's. The Linux backends have it.
// UDP has no connect-time tuple to record (a socket need not connect, and
// one socket can send to many servers), so the socket is found with
// sock_diag when the flow opens. The eBPF backend then reads the process
// that connected it, or that last sent on it, from its map; sock_diag alone
// scans /proc for the one process that has the socket open.
type UDPResolver interface {
	LookupUDP(src, dst netip.AddrPort) (Result, bool)
}
