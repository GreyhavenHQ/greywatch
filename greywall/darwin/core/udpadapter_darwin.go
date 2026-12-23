package main

import "github.com/GreyhavenHQ/greywatch/greywall/internal/quic"

// udpPacketConn adapts one MITM'd UDP flow to net.PacketConn for quic-go: the
// shared adapter (internal/quic), writing back to the client through the
// host bridge.
type udpPacketConn = quic.PacketConn

func newUDPPacketConn(id uint64) *udpPacketConn {
	return quic.NewPacketConn(func(b []byte) { hostUDPWrite(id, b) })
}
