package netcap

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// ip4UDP builds an IPv4 UDP packet (checksums are not needed here: the
// queue hands packets over before they are computed).
func ip4UDP(src, dst netip.AddrPort, payload []byte) []byte {
	p := make([]byte, 20+8+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, protoUDP
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	udpHeader(p[20:], src.Port(), dst.Port(), payload)
	return p
}

// ip6UDP builds an IPv6 UDP packet; ext are extension headers (next-header
// values) put before UDP, each 8 bytes long.
func ip6UDP(src, dst netip.AddrPort, payload []byte, ext ...byte) []byte {
	l4 := len(ext)*8 + 8 + len(payload)
	p := make([]byte, 40+l4)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(l4))
	p[6], p[7] = protoUDP, 64
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	off := 40
	for i, h := range ext {
		if i == 0 {
			p[6] = h
		}
		next := byte(protoUDP)
		if i+1 < len(ext) {
			next = ext[i+1]
		}
		p[off] = next // p[off+1] = 0: 8 bytes
		off += 8
	}
	udpHeader(p[off:], src.Port(), dst.Port(), payload)
	return p
}

func udpHeader(b []byte, sport, dport uint16, payload []byte) {
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint16(b[4:6], uint16(8+len(payload)))
	copy(b[8:], payload)
}

var (
	client4 = netip.MustParseAddrPort("192.0.2.10:50000")
	server4 = netip.MustParseAddrPort("203.0.113.7:443")
	client6 = netip.MustParseAddrPort("[2001:db8::10]:50001")
	server6 = netip.MustParseAddrPort("[2001:db8:1::7]:443")
)

func TestParseUDPPacket(t *testing.T) {
	for name, pkt := range map[string][]byte{
		"ipv4":              ip4UDP(client4, server4, []byte("hello")),
		"ipv6":              ip6UDP(client6, server6, []byte("hello")),
		"ipv6 with options": ip6UDP(client6, server6, []byte("hello"), ipv6HopByHop, ipv6DestOptions),
	} {
		src, dst, payload, ok := parseUDPPacket(pkt)
		wantSrc, wantDst := client4, server4
		if pkt[0]>>4 == 6 {
			wantSrc, wantDst = client6, server6
		}
		if !ok || src != wantSrc || dst != wantDst || string(payload) != "hello" {
			t.Errorf("%s: %v %v %q ok=%v", name, src, dst, payload, ok)
		}
	}
	// An IPv4 header with options, and bytes after the datagram (padding).
	withOpts := ip4UDP(client4, server4, []byte("x"))
	withOpts = append(withOpts[:20], append(make([]byte, 4), withOpts[20:]...)...)
	withOpts[0] = 0x46
	binary.BigEndian.PutUint16(withOpts[2:4], uint16(len(withOpts)))
	withOpts = append(withOpts, 0, 0, 0)
	if _, dst, payload, ok := parseUDPPacket(withOpts); !ok || dst != server4 || string(payload) != "x" {
		t.Errorf("ipv4 options: %v %q ok=%v", dst, payload, ok)
	}
	// An empty datagram is a datagram.
	if _, _, payload, ok := parseUDPPacket(ip4UDP(client4, server4, nil)); !ok || len(payload) != 0 {
		t.Errorf("empty datagram: %q ok=%v", payload, ok)
	}
}

func TestParseUDPPacketRefuses(t *testing.T) {
	good4, good6 := ip4UDP(client4, server4, []byte("hello")), ip6UDP(client6, server6, []byte("hello"))
	mod := func(b []byte, f func([]byte)) []byte {
		c := append([]byte(nil), b...)
		f(c)
		return c
	}
	for name, pkt := range map[string][]byte{
		"empty":              nil,
		"version":            mod(good4, func(b []byte) { b[0] = 0x55 }),
		"short ipv4":         good4[:19],
		"ipv4 tcp":           mod(good4, func(b []byte) { b[9] = 6 }),
		"ipv4 more frags":    mod(good4, func(b []byte) { b[6] = 0x20 }),
		"ipv4 frag offset":   mod(good4, func(b []byte) { b[7] = 1 }),
		"ipv4 ihl":           mod(good4, func(b []byte) { b[0] = 0x44 }),
		"ipv4 total > len":   mod(good4, func(b []byte) { b[3]++ }),
		"ipv4 no udp header": good4[:24],
		"udp length > data":  mod(good4, func(b []byte) { b[25]++ }),
		"udp length < 8":     mod(good4, func(b []byte) { b[24], b[25] = 0, 7 }),
		"short ipv6":         good6[:39],
		"ipv6 payload > len": mod(good6, func(b []byte) { b[5]++ }),
		"ipv6 fragment":      ip6UDP(client6, server6, []byte("x"), 44),
		"ipv6 tcp":           mod(good6, func(b []byte) { b[6] = 6 }),
		"ipv6 ext too long":  mod(ip6UDP(client6, server6, []byte("x"), ipv6HopByHop), func(b []byte) { b[41] = 200 }),
		"ipv6 ext loop":      ip6UDP(client6, server6, nil, 0, 0, 0, 0, 0, 0, 0, 0, 0),
	} {
		if _, _, _, ok := parseUDPPacket(pkt); ok {
			t.Errorf("%s: parsed", name)
		}
	}
}

func FuzzParseUDPPacket(f *testing.F) {
	f.Add(ip4UDP(client4, server4, []byte("hello")))
	f.Add(ip6UDP(client6, server6, []byte("hello"), ipv6HopByHop))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _, payload, ok := parseUDPPacket(pkt)
		if ok && len(payload) > len(pkt) {
			t.Fatal("payload longer than the packet")
		}
	})
}
