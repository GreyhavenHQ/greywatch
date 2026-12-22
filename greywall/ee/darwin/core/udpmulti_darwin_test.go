package main

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The test binary has no host side: a datagram for the "from" callback is
// dropped unless a test records it (withUDPReplies). Production stores
// nothing there, so the order of this init against the others is free.
func init() {
	hostUDPWriteFromFn.Store(func(uint64, netip.AddrPort, []byte) {})
}

type udpSeen struct {
	payload string
	from    netip.AddrPort
}

// udpEcho is a UDP server on 127.0.0.1 that records each datagram with its
// source and answers "<name>:<payload>".
func udpEcho(t *testing.T, name string) (netip.AddrPort, <-chan udpSeen) {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	seen := make(chan udpSeen, 16)
	go func() {
		b := make([]byte, 2048)
		for {
			n, src, err := srv.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			seen <- udpSeen{string(b[:n]), netip.AddrPortFrom(src.Addr().Unmap(), src.Port())}
			_, _ = srv.WriteToUDPAddrPort(append([]byte(name+":"), b[:n]...), src)
		}
	}()
	return srv.LocalAddr().(*net.UDPAddr).AddrPort(), seen
}

type udpReply struct {
	payload string
	from    netip.AddrPort // zero: the first remote (hostUDPWrite)
}

// withUDPReplies records what the flow gives back to the client.
func withUDPReplies(t *testing.T, id uint64) <-chan udpReply {
	t.Helper()
	got := make(chan udpReply, 16)
	withUDPHostHook(t, func(fid uint64, data []byte) {
		if fid == id {
			got <- udpReply{payload: string(data)}
		}
	})
	orig := hostUDPWriteFromFn.Load()
	hostUDPWriteFromFn.Store(func(fid uint64, src netip.AddrPort, data []byte) {
		if fid == id {
			got <- udpReply{string(data), src}
		}
	})
	t.Cleanup(func() { hostUDPWriteFromFn.Store(orig) })
	return got
}

func recvSeen(t *testing.T, what string, c <-chan udpSeen) udpSeen {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: no datagram", what)
		return udpSeen{}
	}
}

func recvReply(t *testing.T, what string, c <-chan udpReply) udpReply {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: no reply", what)
		return udpReply{}
	}
}

func openTestUDPFlow(t *testing.T, id uint64, first netip.AddrPort) *udpFlow {
	t.Helper()
	if rc := openUDPFlow(id, nil, first.Addr().String(), int(first.Port())); rc != 0 {
		t.Fatalf("openUDPFlow rc=%d", rc)
	}
	fs := lookupUDP(id)
	t.Cleanup(fs.close)
	return fs
}

// The fault of 2026-12-17 (measured on a VM): a client socket whose first
// datagram went to port 443 had ALL its later datagrams sent to that first
// remote, also those for other addresses. Each datagram must go to its own
// destination, from one local port, and each reply must come back with its
// real source.
func TestUDPFlowSendsEachDatagramToItsOwnRemote(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})
	a, seenA := udpEcho(t, "A")
	b, seenB := udpEcho(t, "B")
	const id = 4101
	replies := withUDPReplies(t, id)
	openTestUDPFlow(t, id, a)

	// The first datagram is not QUIC: it goes out at once, not after the cap.
	udpDatagram(id, []byte("a1"))
	gotA := recvSeen(t, "A, first datagram", seenA)
	if gotA.payload != "a1" {
		t.Fatalf("A got %q", gotA.payload)
	}
	if r := recvReply(t, "reply of A", replies); r.payload != "A:a1" || r.from.IsValid() {
		t.Fatalf("reply of A = %+v", r)
	}

	udpDatagramTo(id, b, []byte("b1"))
	gotB := recvSeen(t, "B", seenB)
	if gotB.payload != "b1" {
		t.Fatalf("B got %q", gotB.payload)
	}
	if gotB.from != gotA.from {
		t.Fatalf("B saw source %s, A saw %s: one client socket must have one upstream port", gotB.from, gotA.from)
	}
	if r := recvReply(t, "reply of B", replies); r.payload != "B:b1" || r.from != b {
		t.Fatalf("reply of B = %+v, want from %s", r, b)
	}

	udpDatagram(id, []byte("a2"))
	if got := recvSeen(t, "A, second datagram", seenA); got.payload != "a2" || got.from != gotA.from {
		t.Fatalf("A got %+v", got)
	}
	select {
	case v := <-seenA:
		t.Fatalf("A got a datagram that was not for it: %+v", v)
	case <-time.After(100 * time.Millisecond):
	}
}

// Before the client sent to a second remote, its socket can be a connected
// one: a datagram from another address does not go to the client. After
// that, the socket is not connected and takes datagrams from any address.
func TestUDPFlowTakesOtherSourcesOnlyWhenMulti(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})
	a, seenA := udpEcho(t, "A")
	b, seenB := udpEcho(t, "B")
	const id = 4102
	replies := withUDPReplies(t, id)
	fs := openTestUDPFlow(t, id, a)

	udpDatagram(id, []byte("a1"))
	flowAddr := recvSeen(t, "A", seenA).from
	recvReply(t, "reply of A", replies)

	stranger, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(flowAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	if _, err := stranger.Write([]byte("spoof")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-replies:
		t.Fatalf("a datagram from another address went to the client: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}

	udpDatagramTo(id, b, []byte("b1"))
	recvSeen(t, "B", seenB)
	recvReply(t, "reply of B", replies)
	if _, err := stranger.Write([]byte("peer")); err != nil {
		t.Fatal(err)
	}
	want := stranger.LocalAddr().(*net.UDPAddr).AddrPort()
	if r := recvReply(t, "datagram of the third address", replies); r.payload != "peer" || r.from != want {
		t.Fatalf("got %+v, want peer from %s", r, want)
	}
	if in := fs.bytesIn.Load(); in != int64(len("A:a1")+len("B:b1")+len("peer")) {
		t.Fatalf("bytesIn = %d", in)
	}
}

// A send that fails is a lost datagram: the flow stays, and the next
// datagram goes out.
func TestUDPFlowSendFailureKeepsTheFlow(t *testing.T) {
	closed := make(chan struct{}, 1)
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) { closed <- struct{}{} })
	a, seenA := udpEcho(t, "A")
	const id = 4103
	withUDPReplies(t, id)
	fs := openTestUDPFlow(t, id, a)

	c, err := fs.socket()
	if err != nil {
		t.Fatal(err)
	}
	fs.sendUpstream(c, netip.AddrPort{}, []byte("x")) // no destination: the write fails
	if !fs.sendErrLogged.Load() {
		t.Fatal("the failed send was not noted")
	}
	udpDatagram(id, []byte("a1"))
	if got := recvSeen(t, "A", seenA); got.payload != "a1" {
		t.Fatalf("A got %q", got.payload)
	}
	select {
	case <-closed:
		t.Fatal("the flow closed after a failed send")
	default:
	}
}

// A closed flow makes no socket, and its socket's reader ends.
func TestUDPFlowSocketAfterClose(t *testing.T) {
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) {})
	a, _ := udpEcho(t, "A")
	const id = 4104
	fs := openTestUDPFlow(t, id, a)
	c, err := fs.socket()
	if err != nil {
		t.Fatal(err)
	}
	fs.close()
	if _, err := c.WriteToUDPAddrPort([]byte("x"), a); err == nil {
		t.Fatal("the socket stayed open after the close")
	}
	if _, err := fs.socket(); err == nil {
		t.Fatal("a closed flow made a socket")
	}
	udpDatagramTo(id, a, []byte("late")) // unknown flow now: must not panic
}

func TestClassifyQUICSettlesNonQUICAtOnce(t *testing.T) {
	a, _ := udpEcho(t, "A")
	fs := openTestUDPFlow(t, 4105, a)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // classifyLocked's contract: fs.mu held
		defer wg.Done()
		fs.mu.Lock()
		defer fs.mu.Unlock()
		if sni, done := fs.classifyQUIC([]byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}); sni != "" || !done {
			t.Errorf("a STUN header: sni=%q done=%v, want settled", sni, done)
		}
	}()
	wg.Wait()
}

// The fault found 2026-12-21: macOS does not keep the port of a dual-stack
// socket free of IPv4 sockets. Without a port number it can select a port
// that an IPv4 socket holds, and with a port number it accepts the port of a
// socket on 0.0.0.0. The replies for the flow then went to that other socket
// (TestUDPFlowTakesOtherSourcesOnlyWhenMulti failed about 1 time in 1000).
// listenUDPOn must never return a port that an IPv4 socket holds.
func TestListenUDPOnAvoidsPortsHeldOnIPv4(t *testing.T) {
	for _, holder := range []string{"127.0.0.1", "0.0.0.0"} {
		t.Run(holder, func(t *testing.T) {
			held := make(map[int]bool)
			for range 200 {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(holder)})
				if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
					t.Skipf("file limit of the machine: %v", err)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				held[c.LocalAddr().(*net.UDPAddr).Port] = true
			}
			for range 400 {
				c, err := listenUDPOn(0)
				if err != nil {
					t.Fatal(err)
				}
				port := c.LocalAddr().(*net.UDPAddr).Port
				_ = c.Close()
				if held[port] {
					t.Fatalf("listenUDPOn returned port %d, which a socket on %s holds", port, holder)
				}
				if port < udpPortFirst || port > udpPortLast {
					t.Fatalf("port %d is outside %d-%d", port, udpPortFirst, udpPortLast)
				}
			}
		})
	}
}
