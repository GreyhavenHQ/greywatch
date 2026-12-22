package netcap

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// The kernel tests send to an address of TEST-NET-3: it is on no host, so a
// released datagram goes nowhere, and the tests need a route but no network.
var udpTestServer = netip.MustParseAddrPort("203.0.113.7:443")

// kernelSink is a udpSink that tells the test about each call.
type kernelSink struct {
	opens  chan openedFlow
	data   chan string
	closes chan uint64
}

type openedFlow struct {
	key      uint64
	src, dst netip.AddrPort
	hint     core.Hint
	reply    core.UDPReply
	ctl      core.UDPControl
}

func newKernelSink() *kernelSink {
	return &kernelSink{opens: make(chan openedFlow, 16), data: make(chan string, 64), closes: make(chan uint64, 16)}
}

func (s *kernelSink) OpenUDP(key uint64, src, dst netip.AddrPort, h core.Hint, reply core.UDPReply, ctl core.UDPControl) {
	s.opens <- openedFlow{key, src, dst, h, reply, ctl}
}
func (s *kernelSink) UDPDatagram(_ uint64, data []byte) { s.data <- string(data) }
func (s *kernelSink) CloseUDP(key uint64)               { s.closes <- key }

func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s", what)
		panic("unreachable")
	}
}

// startKernelUDP installs the UDP rules and binds the queue with a test sink.
func startKernelUDP(t *testing.T, resolver attrib.Resolver) (*udpCapture, *kernelSink) {
	t.Helper()
	privileged(t)
	if c, err := net.Dial("udp", udpTestServer.String()); err != nil {
		t.Skipf("no route to %s: %v", udpTestServer, err)
	} else {
		_ = c.Close()
	}
	sink := newKernelSink()
	stopping := make(chan struct{})
	u, err := startUDP(sink, resolver, stopping)
	if err != nil {
		t.Skipf("packet queue unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = TeardownRuleset()
		u.stop()
		close(stopping)
	})
	if err := ApplyRuleset(RulesetOptions{ProxyPort: 44397, InterceptPorts: []int{1}, UDPPorts: DefaultUDPPorts}); err != nil {
		t.Fatalf("the nft ruleset with UDP diversion: %v", err)
	}
	return u, sink
}

// requireQueue skips when the kernel has no packet queue (nfnetlink_queue).
func requireQueue(t *testing.T) {
	t.Helper()
	stopping := make(chan struct{})
	defer close(stopping)
	u, err := startUDP(newKernelSink(), nil, stopping)
	if err != nil {
		t.Skipf("packet queue unavailable: %v", err)
	}
	u.stop()
}

func dialUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(udpTestServer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func releasedSet(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	out, err := childproc.Output(ctx, "nft", "list", "set", "inet", TableName, "udp_released4")
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A datagram to UDP/443 waits in the kernel's queue and comes to the sink
// with its addresses and an owner lookup that finds this process. Released,
// the flow's addresses are in the kernel's set and its next datagrams do
// not come through the queue.
func TestUDPKernelRelease(t *testing.T) {
	u, sink := startKernelUDP(t, attrib.NewSockDiag())
	c := dialUDP(t)
	if _, err := c.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	f := recv(t, sink.opens, "flow")
	local := c.LocalAddr().(*net.UDPAddr).AddrPort()
	if f.src != local || f.dst != udpTestServer {
		t.Fatalf("flow %v -> %v, want %v -> %v", f.src, f.dst, local, udpTestServer)
	}
	if got := recv(t, sink.data, "datagram"); got != "first" {
		t.Fatalf("datagram %q", got)
	}
	if f.hint.Lookup == nil {
		t.Fatal("no owner lookup")
	}
	if res, ok := f.hint.Lookup(); !ok || res.PID != os.Getpid() {
		t.Fatalf("owner %+v ok=%v, want pid %d", res, ok, os.Getpid())
	}
	if strings.Contains(releasedSet(t), "203.0.113.7") {
		t.Fatal("in the released set before a verdict")
	}
	if err := f.ctl.Send([]byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := f.ctl.Release(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return strings.Contains(releasedSet(t), "203.0.113.7") })
	if set := releasedSet(t); !strings.Contains(set, local.Addr().String()) || !strings.Contains(set, "443") {
		t.Fatalf("released set:\n%s", set)
	}
	queued := u.d.stats.queued.Load()
	for range 5 {
		if _, err := c.Write([]byte("later")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if got := u.d.stats.queued.Load(); got != queued {
		t.Fatalf("%d datagrams of a released flow came through the queue", got-queued)
	}
	select {
	case d := <-sink.data:
		t.Fatalf("the sink got %q from a released flow", d)
	default:
	}
}

// A blocked flow's datagram is rejected: a connected client gets
// "connection refused" at once, which is what makes a browser use TCP.
func TestUDPKernelBlock(t *testing.T) {
	_, sink := startKernelUDP(t, nil)
	c := dialUDP(t)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	f := recv(t, sink.opens, "flow")
	recv(t, sink.data, "datagram")
	if err := f.ctl.Block(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 16))
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("read after a block: %v, want connection refused", err)
	}
	// The next datagram is rejected too.
	_, _ = c.Write([]byte("again"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 16)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("second read: %v", err)
	}
	if strings.Contains(releasedSet(t), "203.0.113.7") {
		t.Fatal("a blocked flow is in the released set")
	}
}

// A flow the capture takes: the client's datagrams do not leave, and a
// reply comes to the client's socket from the server's address, for a
// connected socket and for one that is not connected.
func TestUDPKernelTakeAndReply(t *testing.T) {
	u, sink := startKernelUDP(t, nil)
	for _, connected := range []bool{true, false} {
		var c *net.UDPConn
		var err error
		if connected {
			c = dialUDP(t)
			_, err = c.Write([]byte("ping"))
		} else {
			if c, err = net.ListenUDP("udp4", nil); err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = c.WriteToUDPAddrPort([]byte("ping"), udpTestServer)
		}
		if err != nil {
			t.Fatal(err)
		}
		f := recv(t, sink.opens, "flow")
		recv(t, sink.data, "datagram")
		f.ctl.(core.UDPTaker).Take()
		if err := f.reply([]byte("pong")); err != nil {
			t.Fatalf("connected=%v reply: %v", connected, err)
		}
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil || string(buf[:n]) != "pong" || from != udpTestServer {
			t.Fatalf("connected=%v: reply %q from %v: %v", connected, buf[:n], from, err)
		}
		// Later datagrams still come to the sink.
		if connected {
			_, _ = c.Write([]byte("more"))
		} else {
			_, _ = c.WriteToUDPAddrPort([]byte("more"), udpTestServer)
		}
		if got := recv(t, sink.data, "datagram of a taken flow"); got != "more" {
			t.Fatalf("datagram %q", got)
		}
	}
	if n := len(u.replies.socks); n != 1 {
		t.Fatalf("%d reply sockets for one server", n)
	}
}

// The daemon's own sockets are marked and never queued (or a relayed flow
// would come back to the queue for ever).
func TestUDPKernelSkipsMarkedSockets(t *testing.T) {
	u, sink := startKernelUDP(t, nil)
	opts := Options{}
	c, err := New(opts, noResolver{}, proc.NewResolver(false), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	d := net.Dialer{Control: c.Options().UDPSocketControl}
	conn, err := d.Dial("udp4", udpTestServer.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("own")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if u.d.stats.queued.Load() != 0 {
		t.Fatal("a marked socket's datagram was queued")
	}
	select {
	case <-sink.opens:
		t.Fatal("a flow for the daemon's own socket")
	default:
	}
}

// With the daemon gone (queue closed, rules still there), datagrams are
// accepted: nothing waits and nothing is refused.
func TestUDPKernelFailsOpen(t *testing.T) {
	u, sink := startKernelUDP(t, nil)
	c := dialUDP(t)
	_, _ = c.Write([]byte("held"))
	recv(t, sink.opens, "flow")
	u.stop()
	for range 3 {
		if _, err := c.Write([]byte("after")); err != nil {
			t.Fatalf("write with no daemon on the queue: %v", err)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Read(make([]byte, 16)); errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal("refused with no daemon on the queue")
	}
}

// The whole path with the shared capture: nft queue -> flow -> sock_diag /
// eBPF owner -> the capture decides -> handed back and released, with a net
// event for this process.
func TestUDPCaptureEndToEnd(t *testing.T) {
	privileged(t)
	requireQueue(t)
	for _, mode := range []string{"sockdiag", "ebpf"} {
		t.Run(mode, func(t *testing.T) {
			resolver, err := attrib.New(mode)
			if err != nil {
				t.Fatal(err)
			}
			if closer, ok := resolver.(interface{ Close() error }); ok {
				defer closer.Close()
			}
			sink := &recSink{}
			c, err := New(Options{ProxyPort: 44396, InterceptPorts: []int{1}}, resolver, proc.NewResolver(false), sink)
			if err != nil {
				t.Fatal(err)
			}
			useDefaultLayer(t, c)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer c.Stop()
			conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(udpTestServer))
			if err != nil {
				t.Skipf("no route: %v", err)
			}
			defer conn.Close()
			// Not a QUIC Initial: decided at once, with no name.
			if _, err := conn.Write([]byte("not quic")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return c.Status().UDPReleased == 1 })
			st := c.Status()
			if !st.UDPDiversion || st.UDPFlows != 1 || st.Attributed != 1 || st.Unattributed != 0 {
				t.Fatalf("status %+v", st)
			}
			waitFor(t, func() bool { return strings.Contains(releasedSet(t), "203.0.113.7") })
			c.Stop() // a flow's net event is written when the flow closes
			waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
			sink.mu.Lock()
			ev := sink.net[0]
			sink.mu.Unlock()
			if ev.Local == nil || ev.Local.Profile != "default" || ev.Payload.Protocol != "udp" || ev.Payload.DestPort != 443 || ev.Payload.DestIP != "203.0.113.7" {
				t.Fatalf("net event %+v local %+v", ev, ev.Local)
			}
		})
	}
}

// A client that sends one datagram and closes its socket: the owner lookup
// can find no socket. No flow is released without an owner (it would leave
// the addresses open with no rule and no event); such a flow is refused and
// its addresses are not in the released set.
func TestUDPCaptureClosedSocket(t *testing.T) {
	privileged(t)
	requireQueue(t)
	resolver, err := attrib.New("sockdiag")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{ProxyPort: 44394, InterceptPorts: []int{1}}, resolver, proc.NewResolver(false), &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	useDefaultLayer(t, c)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	// The sockets belong to a user that is not root, as an attacker's do: a
	// socket of uid 0 that no process has open counts as the kernel's and is
	// let through. The fs uid of one thread sets the owner of its sockets.
	const n = 20
	runtime.LockOSThread()
	if err := unix.Setfsuid(65534); err != nil {
		t.Fatal(err)
	}
	dst := unix.SockaddrInet4{Port: int(udpTestServer.Port()), Addr: udpTestServer.Addr().As4()}
	var sendErr error
	for range n {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			sendErr = err
			break
		}
		sendErr = unix.Sendto(fd, []byte("not quic"), 0, &dst)
		_ = unix.Close(fd)
		if sendErr != nil {
			break
		}
	}
	_ = unix.Setfsuid(0)
	runtime.UnlockOSThread()
	if sendErr != nil {
		t.Skipf("no route: %v", sendErr)
	}
	waitFor(t, func() bool { st := c.Status(); return st.UDPReleased+st.UDPUnowned == n })
	st := c.Status()
	t.Logf("%d flows: %d refused with no owner, %d released", n, st.UDPUnowned, st.UDPReleased)
	if st.UDPUnowned == 0 {
		t.Fatal("no lookup lost the race with close: the test did not exercise the refusal")
	}
	if st.Attributed != st.UDPReleased || st.Unattributed != st.UDPUnowned {
		t.Fatalf("a flow with no owner was released: %+v", st)
	}
	if got := strings.Count(releasedSet(t), "203.0.113.7"); got != int(st.UDPReleased) {
		t.Fatalf("released set has %d flows, want %d:\n%s", got, st.UDPReleased, releasedSet(t))
	}
}

// NoUDP: the table has no UDP chains and nothing is queued.
func TestUDPCaptureOff(t *testing.T) {
	privileged(t)
	c, err := New(Options{ProxyPort: 44395, InterceptPorts: []int{1}, NoUDP: true}, noResolver{}, proc.NewResolver(false), &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if c.Status().UDPDiversion {
		t.Fatal("status reports a UDP diversion with NoUDP")
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	out, err := childproc.Output(ctx, "nft", "list", "table", "inet", TableName)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "udp") || strings.Contains(string(out), "queue") {
		t.Fatalf("UDP rules with NoUDP:\n%s", out)
	}
}
