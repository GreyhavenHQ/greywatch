package netcap

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/attribution"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// udpEcho is an upstream that answers each datagram with "echo:" + it, and
// counts what it received.
type udpEcho struct {
	conn *net.UDPConn
	mu   sync.Mutex
	got  [][]byte
}

func newUDPEcho(t *testing.T) *udpEcho {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e := &udpEcho{conn: conn}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.got = append(e.got, append([]byte(nil), buf[:n]...))
			e.mu.Unlock()
			_, _ = conn.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	return e
}

func (e *udpEcho) addr() netip.AddrPort { return e.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

func (e *udpEcho) received() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.got)
}

// replies collects what the capture sends back to the client.
type replies struct {
	mu  sync.Mutex
	got []string
}

func (r *replies) fn(b []byte) error {
	r.mu.Lock()
	r.got = append(r.got, string(b))
	r.mu.Unlock()
	return nil
}

func (r *replies) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

var clientAddr = netip.MustParseAddrPort("192.0.2.10:50000")

func selfHint() Hint {
	return Hint{Owner: attribution.Result{PID: os.Getpid(), StartTime: selfStart}, OwnerKnown: true}
}

// Datagrams that aren't QUIC classify by count and are relayed both ways,
// the buffered opening included, in order.
func TestUDPRelaysAndReplies(t *testing.T) {
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	r := &replies{}
	c.OpenUDP(7, clientAddr, up.addr(), selfHint(), r.fn, nil)
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		c.UDPDatagram(7, []byte(d))
	}
	waitFor(t, func() bool { return r.count() == 5 })
	r.mu.Lock()
	if r.got[0] != "echo:a" {
		t.Errorf("first reply %q", r.got[0])
	}
	r.mu.Unlock()
	if s := c.Status(); s.UDPFlows != 1 || s.UDPOpen != 1 {
		t.Fatalf("status %+v", s)
	}
	c.CloseUDP(7)
	waitFor(t, func() bool { return c.Status().UDPOpen == 0 })
	c.UDPDatagram(7, []byte("late"))
	if c.Status().UDPUnknown != 1 {
		t.Fatal("a datagram after close must count as unknown")
	}
}

// A denied program's datagrams never leave: the client's QUIC fails and it
// falls back to TCP, where the same decision applies.
func TestUDPDenyDropsFlow(t *testing.T) {
	sink := &recSink{}
	c := newCapture(t, sink)
	useLayer(t, c, selfProfile(`,"enforcement_mode":"enforce","default_action":"deny"`))
	up := newUDPEcho(t)
	r := &replies{}
	c.OpenUDP(1, clientAddr, up.addr(), selfHint(), r.fn, nil)
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		c.UDPDatagram(1, []byte(d))
	}
	time.Sleep(400 * time.Millisecond) // past the identity wait and the decision
	c.UDPDatagram(1, []byte("after"))
	time.Sleep(100 * time.Millisecond)
	if up.received() != 0 || r.count() != 0 {
		t.Fatalf("denied flow relayed: upstream got %d, client got %d", up.received(), r.count())
	}
	c.CloseUDP(1)
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if f := sink.net[0]; f.Local == nil || f.Local.Result != "deny" || f.Local.Rule != "local:self/default" || f.Payload.Protocol != "udp" {
		t.Fatalf("net event %+v local %+v", f.Payload, f.Local)
	}
}

// A real QUIC Initial flight is classified by its SNI, which becomes the
// net event's domain; the flight is relayed once decided.
func TestUDPClassifiesQUICByName(t *testing.T) {
	sink := &recSink{}
	c := newCapture(t, sink)
	useLayer(t, c, selfProfile(""))
	up := newUDPEcho(t)
	c.OpenUDP(3, clientAddr, up.addr(), selfHint(), (&replies{}).fn, nil)
	for _, dg := range quicFlight(t, "api.example.test") {
		c.UDPDatagram(3, dg)
	}
	waitFor(t, func() bool { return up.received() > 0 })
	c.CloseUDP(3)
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	f := sink.net[0]
	if f.Payload.Domain != "api.example.test" || f.Payload.Protocol != "udp" || f.Local == nil || f.Local.Profile != "self" {
		t.Fatalf("net event %+v local %+v", f.Payload, f.Local)
	}
}

// quicFlight captures the Initial datagrams a quic-go client sends to a
// server that never answers.
func quicFlight(t *testing.T, sni string) [][]byte {
	t.Helper()
	sinkConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sinkConn.Close() }()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// Loopback, as the server (no host extension steering).
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer func() { _ = pc.Close() }()
		_, _ = quicgo.Dial(ctx, pc, sinkConn.LocalAddr(), &tls.Config{ServerName: sni, NextProtos: []string{"h3"}}, nil) //nolint:gosec // test client, no server
	}()
	var out [][]byte
	buf := make([]byte, 65535)
	_ = sinkConn.SetReadDeadline(time.Now().Add(time.Second))
	for len(out) < 3 {
		n, _, err := sinkConn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		out = append(out, append([]byte(nil), buf[:n]...))
	}
	if len(out) == 0 {
		t.Fatal("no Initial datagrams captured")
	}
	return out
}

// Another protocol on the port (DTLS / a VPN on UDP/443) is decided on its
// first datagram, not held until the classify cap.
func TestUDPNonQUICDecidedAtOnce(t *testing.T) {
	c := newCapture(t, &recSink{})
	up := newUDPEcho(t)
	r := &replies{}
	c.OpenUDP(4, clientAddr, up.addr(), selfHint(), r.fn, nil)
	c.UDPDatagram(4, []byte{0x16, 0xfe, 0xfd, 0, 0}) // a DTLS record header
	waitFor(t, func() bool { return r.count() == 1 })
}

// slowProcs resolves identities slowly, so a flow is still being decided
// when it closes.
type slowProcs struct{ selfProcs }

func (s slowProcs) Resolve(pid int) (engine.Identity, bool) {
	time.Sleep(150 * time.Millisecond)
	return s.selfProcs.Resolve(pid)
}

// A flow closed while it waits for its owner commits nothing afterwards: no
// upstream dialed, nothing relayed, nothing left running.
func TestUDPCloseDuringDecideCommitsNothing(t *testing.T) {
	c, err := New(Options{ProxyPort: 1}, selfResolver{}, slowProcs{}, nil, &recSink{})
	if err != nil {
		t.Fatal(err)
	}
	up := newUDPEcho(t)
	c.OpenUDP(5, clientAddr, up.addr(), selfHint(), (&replies{}).fn, nil)
	f := c.snapshotUDPFlows()[0]
	c.UDPDatagram(5, []byte("not quic"))
	c.CloseUDP(5)
	time.Sleep(500 * time.Millisecond) // past the slow identity and decide
	f.mu.Lock()
	mode, upstream := f.mode, f.upstream
	f.mu.Unlock()
	if mode != udpDrop || upstream != nil {
		t.Fatalf("closed flow committed: mode=%d upstream=%v", mode, upstream != nil)
	}
	if up.received() != 0 || c.Status().UDPOpen != 0 {
		t.Fatalf("relayed %d, open %d", up.received(), c.Status().UDPOpen)
	}
}
