package main

import (
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// clientConn presents the NE byte-pump as a net.Conn so the embedded greyproxy
// interceptor can terminate TLS on the client side and present a forged leaf.
//
// The NE never hands Go a real client socket (Swift owns it; the flow has no
// fd). Reads pull client->Go bytes from fs.outbound — replaying the bytes that
// were buffered while sniffing the destination name (the ClientHello) first.
// Writes push Go->client bytes through the host write callback and wait for the
// host's ack (fs.writeDone), mirroring pumpInbound's backpressure exactly.
type clientConn struct {
	fs *flowState

	readMu  sync.Mutex
	readBuf []byte // leftover bytes from the current chunk (or the replayed sniff buffer)

	// writeMu serializes Write so a hostWrite and its writeDone ack are paired
	// atomically. The HTTP/2 framer and websocket relay can write the client
	// side from multiple goroutines; without this, two writes would interleave
	// bytes on the NE flow and mis-pair the cap-1 ack.
	writeMu sync.Mutex

	rd pipeDeadline
	wr pipeDeadline
}

// newClientConn adapts fs. It takes ownership of fs.sniffer (the buffered
// ClientHello) and replays it before live client bytes, so the interceptor sees
// the exact handshake the client sent.
func newClientConn(fs *flowState) *clientConn {
	c := &clientConn{fs: fs, rd: makePipeDeadline(), wr: makePipeDeadline()}
	if len(fs.sniffer) > 0 {
		c.readBuf = fs.sniffer
		fs.sniffer = nil
	}
	return c
}

func (c *clientConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		select {
		case data := <-c.fs.outbound:
			c.fs.tookOutbound()
			c.readBuf = data
		case <-c.fs.clientDone:
			// Client half-closed. Drain any chunk that raced in, else EOF.
			select {
			case data := <-c.fs.outbound:
				c.fs.tookOutbound()
				c.readBuf = data
			default:
				return 0, io.EOF
			}
		case <-c.fs.done:
			return 0, io.ErrClosedPipe
		case <-c.rd.wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	// Net-event accounting: bytes read here flow client -> upstream (including the
	// replayed sniff buffer), so they're the originating process's bytes_out. The
	// passthrough path counts the same direction in writeUpstream; the MITM path
	// uses this conn instead, so the two never double-count.
	c.fs.bytesOut.Add(int64(n))
	return n, nil
}

func (c *clientConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.fs.done:
		return 0, io.ErrClosedPipe
	case <-c.wr.wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	// hostWrite copies synchronously; then wait for the host's flow.write ack,
	// the same backpressure pumpInbound applies.
	hostWrite(c.fs.id, p)
	select {
	case <-c.fs.writeDone:
		// Bytes written here flow upstream -> client: the originating process's
		// bytes_in (the MITM analog of pumpInbound's accounting).
		c.fs.bytesIn.Add(int64(len(p)))
		return len(p), nil
	case <-c.fs.done:
		return 0, io.ErrClosedPipe
	case <-c.wr.wait():
		return 0, os.ErrDeadlineExceeded
	}
}

// CloseWrite signals EOF on the client's read side without tearing the flow
// down, so a half-close from the server propagates like pumpInbound's EOF.
func (c *clientConn) CloseWrite() error {
	hostWrite(c.fs.id, nil)
	return nil
}

// Close tears the whole flow down (both directions) and notifies the host.
func (c *clientConn) Close() error {
	c.fs.closeAndNotify()
	return nil
}

func (c *clientConn) LocalAddr() net.Addr { return flowAddr("client") }
func (c *clientConn) RemoteAddr() net.Addr {
	return flowAddr(net.JoinHostPort(c.fs.dstIP, strconv.Itoa(c.fs.dstPort)))
}

func (c *clientConn) SetDeadline(t time.Time) error {
	c.rd.set(t)
	c.wr.set(t)
	return nil
}
func (c *clientConn) SetReadDeadline(t time.Time) error  { c.rd.set(t); return nil }
func (c *clientConn) SetWriteDeadline(t time.Time) error { c.wr.set(t); return nil }

type flowAddr string

func (flowAddr) Network() string  { return "ne-flow" }
func (a flowAddr) String() string { return string(a) }

// pipeDeadline is the deadline mechanism from the standard library's net.Pipe
// (src/net/pipe.go): a resettable timer that closes a channel when it fires, so
// blocked Read/Write select on wait() and unblock with a timeout.
type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makePipeDeadline() pipeDeadline {
	return pipeDeadline{cancel: make(chan struct{})}
}

func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // wait for the timer callback to finish and close cancel
	}
	d.timer = nil

	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}

	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		d.timer = time.AfterFunc(dur, func() { close(d.cancel) })
		return
	}

	if !closed {
		close(d.cancel)
	}
}

func (d *pipeDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
