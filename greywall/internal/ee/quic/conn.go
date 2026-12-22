package quic

import (
	"net"
	"os"
	"sync"
	"time"
)

// PacketConn adapts one diverted UDP flow to net.PacketConn so quic-go can
// run a server over it: ReadFrom yields the client's datagrams (Push), WriteTo
// sends datagrams back to the client (the write func the platform supplied).
// There is exactly one client per flow, so ReadFrom always reports the same
// synthetic remote, enough for quic-go to key its single connection.
//
// quic-go stops the server by closing the conn, so Close unblocks ReadFrom;
// read deadlines are honored best effort (snapshotted per call), which is
// enough for the server's read loop.
type PacketConn struct {
	write  func([]byte)
	local  net.Addr
	remote net.Addr

	in     chan []byte
	closed chan struct{}
	once   sync.Once

	// SentToClient, if set, is called with each datagram's size as it goes
	// back to the client (for the flow's byte counts).
	SentToClient func(n int)

	mu           sync.Mutex
	readDeadline time.Time
}

// packetQueue bounds buffered client datagrams; more are dropped (QUIC
// tolerates loss, and Push must never block the platform).
const packetQueue = 256

// NewPacketConn returns a conn whose writes go to write (it gets its own
// copy of each datagram).
func NewPacketConn(write func([]byte)) *PacketConn {
	return &PacketConn{
		write:  write,
		local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		remote: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443},
		in:     make(chan []byte, packetQueue),
		closed: make(chan struct{}),
	}
}

// Push feeds one client datagram to the server (copied). Never blocks: a
// full queue drops it.
func (c *PacketConn) Push(data []byte) {
	pkt := append([]byte(nil), data...)
	select {
	case c.in <- pkt:
	case <-c.closed:
	default:
	}
}

// Remote is the synthetic address ReadFrom reports.
func (c *PacketConn) Remote() net.Addr { return c.remote }

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-c.in:
		return copy(p, pkt), c.remote, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *PacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.write(append([]byte(nil), p...))
	if c.SentToClient != nil {
		c.SentToClient(len(p))
	}
	return len(p), nil
}

func (c *PacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *PacketConn) LocalAddr() net.Addr { return c.local }

func (c *PacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *PacketConn) SetWriteDeadline(time.Time) error { return nil }
