package netcap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/sockmark"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/panics"
)

// The kernel side of the UDP diversion (udpflows.go): the daemon binds the
// queue the udp_divert chain sends UDP to (nfnetlink_queue), reads each
// packet with its payload and answers with a verdict. Replies of a flow the
// daemon terminates go out from a socket bound to the server's address
// (IP_TRANSPARENT), so the client gets them from the server it sent to, on
// its own socket, connected or not.

const (
	// udpQueueLen bounds the packets the kernel holds for the daemon. With
	// the queue full, or the daemon's socket buffer full, the kernel drops
	// new packets (clients use TCP): the queue has no fail-open flag, or a
	// process could fill it and send QUIC that gets no verdict. With no
	// daemon bound, the rule's "bypass" lets traffic pass.
	udpQueueLen   = 4096
	udpReadBuffer = 4 << 20
)

// udpCapture is the running UDP diversion.
type udpCapture struct {
	nf      *nfqueue.Nfqueue
	d       *udpDiverter
	cancel  context.CancelFunc
	replies *replyPool
	done    chan struct{}
	once    sync.Once
}

// startUDP binds the queue and starts the read loop and the sweep. The
// ruleset that sends packets to the queue is installed after it.
func startUDP(sink udpSink, resolver attrib.Resolver, stopping <-chan struct{}) (*udpCapture, error) {
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      UDPQueueNum,
		MaxPacketLen: 0xffff,
		MaxQueueLen:  udpQueueLen,
		Copymode:     nfqueue.NfQnlCopyPacket,
		AfFamily:     unix.AF_INET,
		WriteTimeout: time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("open the packet queue: %w", err)
	}
	// A full socket buffer must not end the read: the kernel drops the
	// packets it could not hand over, and the loop goes on.
	_ = nf.SetOption(netlink.NoENOBUFS, true)
	_ = nf.Con.SetReadBuffer(udpReadBuffer)

	u := &udpCapture{nf: nf, replies: newReplyPool(), done: make(chan struct{})}
	u.d = newUDPDiverter(queueVerdicts{nf}, sink)
	u.d.replier = u.replies.acquire
	if r, ok := resolver.(attrib.UDPResolver); ok {
		u.d.lookup = r.LookupUDP
	}
	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel
	hook := func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		id := *a.PacketID
		if a.Payload == nil {
			u.d.verdict(nf.SetVerdict(id, nfqueue.NfAccept))
			return 0
		}
		// One packet's panic ends that packet, not the read loop: without
		// the loop the kernel accepts everything and nothing is captured.
		defer func() {
			if p := recover(); p != nil {
				panics.Log("udp diversion", "packet accepted", p)
				_ = nf.SetVerdict(id, nfqueue.NfAccept)
			}
		}()
		u.d.onPacket(id, *a.Payload)
		return 0
	}
	var lastErr string
	onError := func(err error) int {
		select {
		case <-ctx.Done():
			return 1
		case <-stopping:
			return 1
		default:
		}
		var op *netlink.OpError
		if errors.As(err, &op) && (op.Timeout() || op.Temporary()) {
			return 0
		}
		if s := err.Error(); s != lastErr {
			lastErr = s
			logx.Logf(logx.Core, "udp diversion: read: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, hook, onError); err != nil {
		cancel()
		_ = nf.Close()
		return nil, fmt.Errorf("bind packet queue %d: %w", UDPQueueNum, err)
	}
	go u.sweepLoop(stopping)
	return u, nil
}

func (u *udpCapture) sweepLoop(stopping <-chan struct{}) {
	t := time.NewTicker(udpSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-u.done:
			return
		case <-stopping:
			return
		case <-t.C:
			u.d.sweep()
		}
	}
}

// stop ends the flows (held datagrams are accepted) and closes the queue;
// the kernel accepts what it still holds for it. Call it after the ruleset
// is removed.
func (u *udpCapture) stop() {
	u.once.Do(func() {
		close(u.done)
		u.d.stop()
		u.cancel()
		_ = u.nf.Close()
		u.replies.closeAll()
		s := &u.d.stats
		logx.Logf(logx.Core, "udp diversion stopped: %d datagrams queued, %d not UDP, %d refused (flow limit), %d held too long, %d verdict errors",
			s.queued.Load(), s.notUDP.Load(), s.refused.Load(), s.expired.Load(), s.verdictErrs.Load())
	})
}

// queueVerdicts is the packetQueue on nfnetlink_queue.
type queueVerdicts struct{ nf *nfqueue.Nfqueue }

func (q queueVerdicts) Accept(id uint32, mark uint32) error {
	if mark == 0 {
		return q.nf.SetVerdict(id, nfqueue.NfAccept)
	}
	return q.nf.SetVerdictWithOption(id, nfqueue.NfAccept, nfqueue.WithMark(mark))
}

func (q queueVerdicts) Drop(id uint32) error { return q.nf.SetVerdict(id, nfqueue.NfDrop) }

// replyPool holds one socket per server address, shared by the flows to
// that server. Each is bound to the server's address, which is not a local
// address: IP_TRANSPARENT permits that (CAP_NET_ADMIN).
type replyPool struct {
	mu     sync.Mutex
	socks  map[netip.AddrPort]*replySock
	closed bool
}

type replySock struct {
	pool   *replyPool
	server netip.AddrPort
	conn   *net.UDPConn
	refs   int
}

func newReplyPool() *replyPool { return &replyPool{socks: map[netip.AddrPort]*replySock{}} }

// acquire returns the sender for one server address (a udpDiverter replier).
func (p *replyPool) acquire(server netip.AddrPort) (replySender, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errFlowClosed
	}
	if s := p.socks[server]; s != nil {
		s.refs++
		return &replyRef{s: s}, nil
	}
	conn, err := listenTransparent(server)
	if err != nil {
		return nil, fmt.Errorf("reply socket for %s: %w", server, err)
	}
	s := &replySock{pool: p, server: server, conn: conn, refs: 1}
	p.socks[server] = s
	return &replyRef{s: s}, nil
}

func (p *replyPool) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for k, s := range p.socks {
		_ = s.conn.Close()
		delete(p.socks, k)
	}
}

// replyRef is one flow's hold on a reply socket.
type replyRef struct {
	s    *replySock
	once sync.Once
}

func (r *replyRef) Send(to netip.AddrPort, payload []byte) error {
	_, err := r.s.conn.WriteToUDPAddrPort(payload, to)
	return err
}

func (r *replyRef) Close() {
	r.once.Do(func() {
		p := r.s.pool
		p.mu.Lock()
		defer p.mu.Unlock()
		r.s.refs--
		if r.s.refs == 0 && p.socks[r.s.server] == r.s {
			delete(p.socks, r.s.server)
			_ = r.s.conn.Close()
		}
	})
}

// listenTransparent opens a UDP socket bound to addr, an address of another
// host. The socket is marked, so the diversion does not queue what it sends.
func listenTransparent(addr netip.AddrPort) (*net.UDPConn, error) {
	network, level, opt := "udp4", unix.SOL_IP, unix.IP_TRANSPARENT
	if addr.Addr().Is6() {
		network, level, opt = "udp6", unix.SOL_IPV6, unix.IPV6_TRANSPARENT
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			// Several daemons' sockets for one server (a restart) must not
			// refuse each other.
			if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
				return
			}
			if serr = unix.SetsockoptInt(int(fd), level, opt, 1); serr != nil {
				return
			}
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, sockmark.Mark)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), network, addr.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}
