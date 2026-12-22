package attrib

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// udpPair opens a server socket and a client socket on loopback. A
// connected client is what Chromium uses for QUIC; an unconnected one sends
// with sendto (quic-go).
func udpPair(t *testing.T, address string, connected bool) (client *net.UDPConn, src, dst netip.AddrPort) {
	return udpPairNet(t, address, connected, "")
}

// udpPairNet is udpPair with the client socket's network ("udp": a
// dual-stack IPv6 socket, which sends IPv4 as an IPv4-mapped address).
func udpPairNet(t *testing.T, address string, connected bool, clientNetwork string) (client *net.UDPConn, src, dst netip.AddrPort) {
	t.Helper()
	server, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	dst = netip.MustParseAddrPort(server.LocalAddr().String())
	if connected {
		client, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	} else {
		network := "udp4"
		if dst.Addr().Is6() {
			network = "udp6"
		}
		if clientNetwork != "" {
			network = clientNetwork
		}
		client, err = net.ListenUDP(network, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if connected {
		_, err = client.Write([]byte("x"))
	} else {
		_, err = client.WriteToUDPAddrPort([]byte("x"), dst)
	}
	if err != nil {
		t.Fatal(err)
	}
	port := client.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	// The source address of an unconnected socket is the route's: loopback.
	return client, netip.AddrPortFrom(dst.Addr(), port), dst
}

var udpCases = []struct {
	name, address string
	connected     bool
}{
	{"ipv4 connected", "127.0.0.1:0", true},
	{"ipv4 unconnected", "127.0.0.1:0", false},
	{"ipv6 connected", "[::1]:0", true},
	{"ipv6 unconnected", "[::1]:0", false},
}

// sock_diag finds this process's UDP socket from the flow's addresses, for
// a connected socket and for one that is only bound. Needs NETLINK_SOCK_DIAG
// with udp_diag (any user on most kernels) and /proc.
func TestSockDiagUDP(t *testing.T) {
	for _, tc := range udpCases {
		t.Run(tc.name, func(t *testing.T) {
			_, src, dst := udpPair(t, tc.address, tc.connected)
			sk, err := QueryUDPSocket(src, dst)
			if err != nil {
				t.Skipf("udp sock_diag unavailable: %v", err)
			}
			if sk.Inode == 0 || sk.UID != uint32(os.Geteuid()) {
				t.Fatalf("socket %+v", sk)
			}
			res, ok := NewSockDiag().LookupUDP(src, dst)
			if !ok || res.PID != os.Getpid() || res.UID != uint32(os.Geteuid()) {
				t.Fatalf("lookup %+v ok=%v, want pid %d", res, ok, os.Getpid())
			}
		})
	}
}

// The lookup must find the client's socket, not the server's: with the
// addresses the wrong way round it finds the server socket (same process
// here, so compare inodes).
func TestSockDiagUDPIsTheClientSocket(t *testing.T) {
	client, src, dst := udpPair(t, "127.0.0.1:0", true)
	sk, err := QueryUDPSocket(src, dst)
	if err != nil {
		t.Skipf("udp sock_diag unavailable: %v", err)
	}
	raw, err := client.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var inode uint64
	_ = raw.Control(func(fd uintptr) { inode = socketInode(t, fd) })
	if sk.Inode != inode {
		t.Fatalf("found inode %d, the client socket is %d", sk.Inode, inode)
	}
}

func TestSockDiagUDPNoMatch(t *testing.T) {
	src := netip.MustParseAddrPort("127.0.0.1:1")
	dst := netip.MustParseAddrPort("127.0.0.1:2")
	if sk, err := QueryUDPSocket(src, dst); err == nil && sk.Inode != 0 {
		t.Fatalf("unexpected match %+v", sk)
	}
	if res, ok := NewSockDiag().LookupUDP(src, dst); ok {
		t.Fatalf("unexpected owner %+v", res)
	}
}

// A socket that no process has open is the kernel's only when its uid is 0.
// A user's socket with no process (the descriptor is in transit) is not.
func TestSockDiagOwnerNoProcess(t *testing.T) {
	const noSuchInode = 0xfffffff0
	s := NewSockDiag()
	if res, ok := s.owner(Socket{Inode: noSuchInode, UID: 0}, time.Now()); ok || !res.NoProcess {
		t.Fatalf("uid 0: %+v ok=%v", res, ok)
	}
	if res, ok := s.owner(Socket{Inode: noSuchInode, UID: 1000}, time.Now()); ok || res.NoProcess {
		t.Fatalf("uid 1000: %+v ok=%v", res, ok)
	}
}

// The eBPF backend reads the owner from its map by the socket's cookie, with
// no /proc scan: the connect hook for a connected socket, the sendmsg hook
// for an unconnected one.
func TestEBPFUDP(t *testing.T) {
	requireEBPF(t)
	r, err := NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range udpCases {
		t.Run(tc.name, func(t *testing.T) {
			_, src, dst := udpPair(t, tc.address, tc.connected)
			res, ok := r.LookupUDP(src, dst)
			if !ok || res.PID != os.Getpid() || res.UID != uint32(os.Geteuid()) || res.FullScans != 0 {
				t.Fatalf("lookup %+v ok=%v, want pid %d", res, ok, os.Getpid())
			}
			if res.StillValid == nil || !res.StillValid() {
				t.Fatal("owner not valid")
			}
		})
	}
}

// A socket that sent before the hooks were attached is not in the map: the
// fallback finds it with the /proc scan, and without the fallback it has no
// owner. Its next datagram is recorded by the sendmsg hook.
func TestEBPFUDPPredatingSocket(t *testing.T) {
	requireEBPF(t)
	client, src, dst := udpPair(t, "127.0.0.1:0", false)
	strict, err := NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()
	if res, ok := strict.LookupUDP(src, dst); ok {
		t.Fatalf("an owner without a record: %+v", res)
	}
	auto, err := NewEBPF(true)
	if err != nil {
		t.Fatal(err)
	}
	defer auto.Close()
	if res, ok := auto.LookupUDP(src, dst); !ok || res.PID != os.Getpid() || res.FullScans != 1 {
		t.Fatalf("fallback lookup %+v ok=%v", res, ok)
	}
	if _, err := client.WriteToUDPAddrPort([]byte("y"), dst); err != nil {
		t.Fatal(err)
	}
	if res, ok := strict.LookupUDP(src, dst); !ok || res.PID != os.Getpid() || res.FullScans != 0 {
		t.Fatalf("after a send: %+v ok=%v", res, ok)
	}
}

// A dual-stack IPv6 socket that sends to an IPv4 server: the packets are
// IPv4, so the flow's addresses are IPv4, and the socket is still found.
func TestUDPLookupDualStackSocket(t *testing.T) {
	_, src, dst := udpPairNet(t, "127.0.0.1:0", false, "udp")
	if _, err := QueryUDPSocket(src, dst); err != nil {
		t.Skipf("udp sock_diag unavailable: %v", err)
	}
	if res, ok := NewSockDiag().LookupUDP(src, dst); !ok || res.PID != os.Getpid() {
		t.Fatalf("sock_diag: %+v ok=%v", res, ok)
	}
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		return
	}
	r, err := NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, src, dst = udpPairNet(t, "127.0.0.1:0", false, "udp")
	if res, ok := r.LookupUDP(src, dst); !ok || res.PID != os.Getpid() || res.FullScans != 0 {
		t.Fatalf("ebpf: %+v ok=%v", res, ok)
	}
}
