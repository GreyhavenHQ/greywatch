package attrib

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SockDiag is the netlink + procfs resolver.
type SockDiag struct{}

// NewSockDiag returns the sock_diag backend.
func NewSockDiag() *SockDiag { return &SockDiag{} }

func (*SockDiag) Name() string { return "sockdiag" }

// Lookup implements Resolver.
func (s *SockDiag) Lookup(src, dst netip.AddrPort) (Result, bool) {
	start := time.Now()
	inode, uid, err := QueryInode(src, dst)
	if err != nil || inode == 0 {
		return Result{}, false
	}
	pid, scans := s.findPID(inode)
	if pid == 0 {
		return Result{Inode: inode, UID: uid, Elapsed: time.Since(start)}, false
	}
	return Result{PID: pid, UID: uid, Inode: inode, Elapsed: time.Since(start), FullScans: scans}, true
}

// LookupUDP implements UDPResolver: the socket that holds the flow's
// addresses, then the one process that has it open.
func (s *SockDiag) LookupUDP(src, dst netip.AddrPort) (Result, bool) {
	start := time.Now()
	sk, err := QueryUDPSocket(src, dst)
	if err != nil || sk.Inode == 0 {
		return Result{}, false
	}
	return s.owner(sk, start)
}

// owner finds the one process that has the socket open. A socket of uid 0
// that no process has open is the kernel's (NoProcess). A user's socket
// with no process (the descriptor is in transit between processes) is not:
// its owner is only not known.
func (s *SockDiag) owner(sk Socket, start time.Time) (Result, bool) {
	pid, holders, scans := s.holders(sk.Inode)
	if holders != 1 {
		return Result{Inode: sk.Inode, UID: sk.UID, Elapsed: time.Since(start), FullScans: scans,
			NoProcess: holders == 0 && sk.UID == 0}, false
	}
	return Result{PID: pid, UID: sk.UID, Inode: sk.Inode, Elapsed: time.Since(start), FullScans: scans}, true
}

// findPID requires a unique current process holding the socket inode.
func (s *SockDiag) findPID(inode uint64) (int, int) {
	pid, holders, scans := s.holders(inode)
	if holders != 1 {
		return 0, scans
	}
	return pid, scans
}

// holders counts the processes that have the socket open (it stops at 2)
// and returns the first. A /proc that cannot be read counts as 2: not
// known, which is not the same as none.
func (s *SockDiag) holders(inode uint64) (pid, n, scans int) {
	target := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, 2, 1
	}
	for _, e := range entries {
		p, err := strconv.Atoi(e.Name())
		if err != nil || p <= 0 {
			continue
		}
		if pidHasSocket(p, target) {
			if n++; n == 1 {
				pid = p
			} else {
				return pid, n, 1
			}
		}
	}
	return pid, n, 1
}

func pidHasSocket(pid int, target string) bool {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(dir, fd.Name()))
		if err == nil && link == target {
			return true
		}
	}
	return false
}

// inet_diag wire structs (linux/inet_diag.h). Sizes are fixed by the ABI.
const (
	sizeofInetDiagReqV2 = 56
	sizeofInetDiagMsg   = 72
	tcpfAll             = 0xfff
)

// Socket is what sock_diag reports about one socket.
type Socket struct {
	Inode uint64
	UID   uint32
	// Cookie is the kernel's socket cookie, the value an eBPF program gets
	// from bpf_get_socket_cookie.
	Cookie uint64
}

// QueryInode asks the kernel (SOCK_DIAG_BY_FAMILY, exact-match request) for
// the TCP socket whose local endpoint is src and remote endpoint is dst, and
// returns its inode and owning uid.
func QueryInode(src, dst netip.AddrPort) (inode uint64, uid uint32, err error) {
	sk, err := querySocket(unix.IPPROTO_TCP, src, dst)
	return sk.Inode, sk.UID, err
}

// QueryUDPSocket asks the kernel for the UDP socket that receives a
// datagram sent from dst to src: the socket of the client whose local
// address is src and that sends to dst. It matches a socket connected to
// dst and one that is only bound to src's port.
func QueryUDPSocket(src, dst netip.AddrPort) (Socket, error) {
	// udp_diag looks the socket up with the request's "source" as the
	// remote address and its "destination" as the local one ("src and dst
	// are swapped for historical reasons", net/ipv4/udp_diag.c).
	return querySocket(unix.IPPROTO_UDP, dst, src)
}

// querySocket sends one exact-match request: idSrc and idDst fill the
// request's inet_diag_sockid source and destination.
func querySocket(proto uint8, idSrc, idDst netip.AddrPort) (sk Socket, err error) {
	src, dst := idSrc, idDst
	src4, dst4 := src.Addr().Unmap(), dst.Addr().Unmap()
	family := uint8(unix.AF_INET6)
	if src4.Is4() && dst4.Is4() {
		family = unix.AF_INET
	}
	req := make([]byte, sizeofInetDiagReqV2)
	req[0] = family
	req[1] = proto
	binary.NativeEndian.PutUint32(req[4:8], tcpfAll)
	// inet_diag_sockid: sport(be16) dport(be16) src[16] dst[16] if(4) cookie[8]
	binary.BigEndian.PutUint16(req[8:10], src.Port())
	binary.BigEndian.PutUint16(req[10:12], dst.Port())
	putAddr(req[12:28], src4, family)
	putAddr(req[28:44], dst4, family)
	binary.NativeEndian.PutUint32(req[48:52], ^uint32(0)) // INET_DIAG_NOCOOKIE
	binary.NativeEndian.PutUint32(req[52:56], ^uint32(0))

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return Socket{}, fmt.Errorf("sock_diag socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	hdr := unix.NlMsghdr{
		Len:   uint32(unix.NLMSG_HDRLEN + sizeofInetDiagReqV2),
		Type:  unix.SOCK_DIAG_BY_FAMILY,
		Flags: unix.NLM_F_REQUEST,
		Seq:   1,
	}
	msg := make([]byte, 0, hdr.Len)
	msg = append(msg, (*[unix.NLMSG_HDRLEN]byte)(unsafe.Pointer(&hdr))[:]...) //nolint:gosec // netlink header serialization
	msg = append(msg, req...)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return Socket{}, fmt.Errorf("sock_diag send: %w", err)
	}

	buf := make([]byte, 8192)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return Socket{}, fmt.Errorf("sock_diag recv: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return Socket{}, err
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case unix.NLMSG_ERROR:
			if len(m.Data) >= 4 {
				if errno := -int32(binary.NativeEndian.Uint32(m.Data[:4])); errno != 0 { //nolint:gosec // nlmsgerr.error is a negative errno
					return Socket{}, unix.Errno(errno) //nolint:gosec // small positive errno
				}
			}
			return Socket{}, errors.New("sock_diag: error reply")
		case unix.SOCK_DIAG_BY_FAMILY:
			if len(m.Data) < sizeofInetDiagMsg {
				return Socket{}, errors.New("sock_diag: short reply")
			}
			// inet_diag_msg: family(1) state(1) timer(1) retrans(1) id(48)
			// expires(4) rqueue(4) wqueue(4) uid(4) inode(4)
			// The id (sockid) starts at 4; its cookie is two native u32,
			// low word first, at 44.
			sk.Cookie = uint64(binary.NativeEndian.Uint32(m.Data[44:48])) | uint64(binary.NativeEndian.Uint32(m.Data[48:52]))<<32
			sk.UID = binary.NativeEndian.Uint32(m.Data[64:68])
			sk.Inode = uint64(binary.NativeEndian.Uint32(m.Data[68:72]))
			return sk, nil
		}
	}
	return Socket{}, errors.New("sock_diag: no match")
}

func putAddr(dst []byte, a netip.Addr, family uint8) {
	if family == unix.AF_INET {
		b := a.As4()
		copy(dst[:4], b[:])
		return
	}
	b := a.As16()
	copy(dst, b[:])
}
