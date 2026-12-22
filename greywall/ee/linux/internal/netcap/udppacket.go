package netcap

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoUDP        = 17
	ipv6HopByHop    = 0
	ipv6Routing     = 43
	ipv6DestOptions = 60
	udpHeaderLen    = 8
)

// parseUDPPacket reads an IP packet as the queue hands it over (from the IP
// header) and returns the UDP addresses and payload. ok is false for
// anything that is not one whole UDP datagram: a fragment, another
// protocol, a length that does not agree. The payload is a part of pkt.
func parseUDPPacket(pkt []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	if len(pkt) < 1 {
		return src, dst, nil, false
	}
	var (
		srcIP, dstIP netip.Addr
		l4           []byte
	)
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return src, dst, nil, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		// More-fragments set or a fragment offset: not a whole datagram.
		if ihl < 20 || total < ihl || total > len(pkt) || pkt[9] != protoUDP || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return src, dst, nil, false
		}
		srcIP, dstIP = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		l4 = pkt[ihl:total]
	case 6:
		if len(pkt) < 40 {
			return src, dst, nil, false
		}
		end := 40 + int(binary.BigEndian.Uint16(pkt[4:6]))
		if end > len(pkt) {
			return src, dst, nil, false
		}
		next, off := pkt[6], 40
		// The extension headers that can come before UDP. A fragment header
		// (44) or anything else ends the parse.
		for hops := 0; next != protoUDP; hops++ {
			if hops == 8 || (next != ipv6HopByHop && next != ipv6Routing && next != ipv6DestOptions) || off+8 > end {
				return src, dst, nil, false
			}
			next, off = pkt[off], off+(int(pkt[off+1])+1)*8
			if off > end {
				return src, dst, nil, false
			}
		}
		srcIP, dstIP = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		l4 = pkt[off:end]
	default:
		return src, dst, nil, false
	}
	if len(l4) < udpHeaderLen {
		return src, dst, nil, false
	}
	n := int(binary.BigEndian.Uint16(l4[4:6]))
	if n < udpHeaderLen || n > len(l4) {
		return src, dst, nil, false
	}
	src = netip.AddrPortFrom(srcIP, binary.BigEndian.Uint16(l4[0:2]))
	dst = netip.AddrPortFrom(dstIP, binary.BigEndian.Uint16(l4[2:4]))
	return src, dst, l4[udpHeaderLen:n], true
}
