package netcap

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

// originalSource recovers the pre-NAT source. Redirect can remap source ports
// when connections to different destinations share a local port. RemoteAddr
// then differs from the tuple captured by eBPF and from the client's socket.
// Always query, even when the translated tuple happens to match another owner.
func originalSource(c *net.TCPConn, dst netip.AddrPort) (netip.AddrPort, error) {
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	ct, err := conntrack.Dial(nil)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer func() { _ = ct.Close() }()
	// A separate socket per query keeps timeout/cancellation local to the flow.
	timer := time.AfterFunc(time.Second, func() { _ = ct.Close() })
	defer timer.Stop()
	flow, err := ct.Get(conntrack.Flow{TupleReply: conntrack.Tuple{
		IP:    conntrack.IPTuple{SourceAddress: local.Addr().Unmap(), DestinationAddress: remote.Addr().Unmap()},
		Proto: conntrack.ProtoTuple{Protocol: unix.IPPROTO_TCP, SourcePort: local.Port(), DestinationPort: remote.Port()},
	}})
	if err != nil {
		return netip.AddrPort{}, err
	}
	orig := flow.TupleOrig
	if netip.AddrPortFrom(orig.IP.DestinationAddress.Unmap(), orig.Proto.DestinationPort) != dst {
		return netip.AddrPort{}, fmt.Errorf("conntrack destination mismatch")
	}
	return netip.AddrPortFrom(orig.IP.SourceAddress.Unmap(), orig.Proto.SourcePort), nil
}
