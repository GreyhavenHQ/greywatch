package netcap

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ip6tSoOriginalDst is IP6T_SO_ORIGINAL_DST (same numeric value as the v4
// option, on SOL_IPV6).
const ip6tSoOriginalDst = 80

// originalDst returns the destination the client actually connected to before
// nftables redirected it here.
func originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var (
		ap   netip.AddrPort
		serr error
	)
	err = raw.Control(func(fd uintptr) {
		// Try IPv4 first; on a v6 socket carrying v4-mapped traffic the kernel
		// still answers the v4 option, and a native v6 socket answers the v6 one.
		if a, err := getsockoptSockaddr(fd, unix.SOL_IP, unix.SO_ORIGINAL_DST, 16); err == nil {
			ap = a
			return
		}
		a, err := getsockoptSockaddr(fd, unix.SOL_IPV6, ip6tSoOriginalDst, 28)
		if err != nil {
			serr = err
			return
		}
		ap = a
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	if serr != nil {
		return netip.AddrPort{}, fmt.Errorf("SO_ORIGINAL_DST: %w", serr)
	}
	return ap, nil
}

func getsockoptSockaddr(fd uintptr, level, opt int, size uint32) (netip.AddrPort, error) {
	buf := make([]byte, size)
	l := size
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, uintptr(level), uintptr(opt),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0) //nolint:gosec // raw getsockopt: no typed wrapper for SO_ORIGINAL_DST
	if errno != 0 {
		return netip.AddrPort{}, errno
	}
	family := binary.NativeEndian.Uint16(buf[0:2])
	port := binary.BigEndian.Uint16(buf[2:4])
	switch family {
	case unix.AF_INET:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[4:8])), port), nil
	case unix.AF_INET6:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(buf[8:24])).Unmap(), port), nil
	}
	return netip.AddrPort{}, fmt.Errorf("unexpected address family %d", family)
}
