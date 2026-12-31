package sniffing

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	xio "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/io"
)

// One HTTP/1.1 request and the wait for its answer. The program decides how
// long it waits, as without the proxy: there is no limit for a server that
// is slow to answer. What ends the wait instead:
//
//   - the program's connection breaks (clientWatch): the upstream closes.
//   - the program ends its sending side. A close and a half-close of a
//     program that still reads look the same here, so the answer gets
//     ReadTimeout more.
//   - the server is gone: TCP keep-alive, which net.Dialer turns on.
//
// The answer is read while the request is still being sent, so a server that
// refuses an upload early (413) is heard.

// Vars for tests.
var (
	// earlyAnswerTime is how long an answer may still come after the
	// request could not be sent whole.
	earlyAnswerTime = 5 * time.Second
	// uploadEndTime: an upload that ends this soon after the answer's head
	// ended before it; only the goroutine was late to say so.
	uploadEndTime = 50 * time.Millisecond
)

// clientWatch notices that the client goes away while the proxy waits for the
// server. It peeks at the client's reader: a next request that comes early
// stays in the buffer. Every other read of the client must go through Read
// or come after wait, because a peek may still run.
type clientWatch struct {
	br   *bufio.Reader
	conn net.Conn
	done chan struct{} // the running peek; nil without one
}

// drain reads and drops what is left of a request's body, at most
// denyDrainBytes for at most denyDrainTime, before the connection closes. A
// close with the body still unread sends a TCP reset, and the client can lose
// the answer it was just sent. Nothing is kept, so this holds no memory.
func (w *clientWatch) drain(body io.Reader) {
	if body == nil || body == http.NoBody {
		return
	}
	_ = w.conn.SetReadDeadline(time.Now().Add(denyDrainTime))
	_, _ = io.Copy(io.Discard, io.LimitReader(body, denyDrainBytes))
}

// start calls gone with the error when the client's stream ends. Only one
// peek runs at a time: the caller waited for the last one.
func (w *clientWatch) start(gone func(error)) {
	done := make(chan struct{})
	w.done = done
	go func() {
		defer close(done)
		if _, err := w.br.Peek(1); err != nil {
			gone(err)
		}
	}()
}

// wait returns when no peek runs: the client sent a byte or is gone. The
// read that follows would block for the same time.
func (w *clientWatch) wait() {
	if w.done != nil {
		<-w.done
		w.done = nil
	}
}

func (w *clientWatch) Read(p []byte) (int, error) {
	w.wait()
	return w.br.Read(p)
}

// sendBody is the client's body as the send reads it. It keeps a read error,
// which tells a client that broke the upload off from a server that stopped
// reading. Its Close does nothing: net/http's reads the whole rest of the
// body for as long as the client sends (drain has limits).
type sendBody struct {
	io.Reader
	err  error
	last atomic.Int64 // when the last read ended, UnixNano
}

func (b *sendBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.last.Store(time.Now().UnixNano())
	if err != nil && err != io.EOF {
		b.err = err
	}
	return n, err
}

func (b *sendBody) Close() error { return nil }

// exchange is one request on its way to the server.
type exchange struct {
	cc   io.ReadWriteCloser
	body *sendBody     // nil without one
	sent chan struct{} // closed when the request was sent, or failed
	err  error         // the send error; read it after sent

	mu      sync.Mutex
	waiting bool // for the answer's head
}

// whileWaiting runs f unless the answer's head is there: a deadline that is
// set later would cut the answer's body.
func (x *exchange) whileWaiting(f func()) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.waiting {
		f()
	}
}

// send starts to write req to cc. body is the client's end of req.Body; nil
// without one.
func (h *Sniffer) send(cc io.ReadWriteCloser, req *http.Request, body *sendBody, client *clientWatch) *exchange {
	x := &exchange{cc: cc, body: body, sent: make(chan struct{}), waiting: true}
	limit := func(d time.Duration) func() {
		return func() { _ = xio.SetReadDeadline(cc, time.Now().Add(d)) }
	}
	go func() {
		defer close(x.sent)
		x.err = req.Write(cc)
		if body != nil && body.err != nil {
			// The client broke off: no answer can come.
			x.whileWaiting(func() { _ = cc.Close() })
			return
		}
		if x.err != nil {
			x.whileWaiting(limit(earlyAnswerTime))
			return
		}
		// The body is read to its end: the client's reader is free.
		x.whileWaiting(func() {
			client.start(func(err error) {
				if errors.Is(err, io.EOF) {
					x.whileWaiting(limit(h.ReadTimeout))
					return
				}
				x.whileWaiting(func() { _ = cc.Close() })
			})
		})
	}()
	return x
}

// answer reads the server's final answer and passes each interim one (100
// Continue, 103 Early Hints) on to rw. 101 is final: the protocol changes.
func (x *exchange) answer(rw io.Writer, req *http.Request) (*http.Response, error) {
	br := bufio.NewReader(x.cc)
	for {
		resp, err := http.ReadResponse(br, req)
		if err == nil && resp.StatusCode < http.StatusOK && resp.StatusCode != http.StatusSwitchingProtocols {
			if req.ProtoAtLeast(1, 1) { // HTTP/1.0 has none
				_ = resp.Write(rw)
			}
			resp.Body.Close()
			continue
		}
		x.mu.Lock()
		x.waiting = false
		x.mu.Unlock()
		if err != nil {
			if x.sentWithin(0) && x.err != nil {
				return nil, x.err
			}
			return nil, fmt.Errorf("read response: %w", err)
		}
		_ = xio.SetReadDeadline(x.cc, time.Time{})
		return resp, nil
	}
}

// uploadOver waits for the end of the send, and reports true when the rest of
// the body has no reader before that: the server ends its connection, or,
// with idle, the client sends nothing for that long (the server said that it
// closes, so the client may never send the rest). Call it only when nothing
// else reads cc. A server has nothing to say here, so a byte from it counts
// as the end.
func (x *exchange) uploadOver(idle time.Duration) bool {
	// Without a deadline the read could not be ended.
	if _, ok := x.cc.(interface{ SetReadDeadline(time.Time) error }); !ok || x.sentWithin(0) {
		return false
	}
	left := make(chan bool, 1)
	go func() {
		_, err := x.cc.Read(make([]byte, 1))
		left <- !errors.Is(err, os.ErrDeadlineExceeded)
	}()
	var tick <-chan time.Time
	start := time.Now()
	if idle > 0 && x.body != nil {
		t := time.NewTicker(max(idle/4, time.Millisecond))
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-x.sent:
			// The connection goes to the next request: end the read.
			_ = xio.SetReadDeadline(x.cc, time.Now())
			gone := <-left
			_ = xio.SetReadDeadline(x.cc, time.Time{})
			return gone
		case <-left:
			return true
		case <-tick:
			last := time.Unix(0, x.body.last.Load())
			if last.Before(start) {
				last = start
			}
			if time.Since(last) >= idle {
				return true // the caller closes cc, which ends the read
			}
		}
	}
}

// sentWithin waits at most d for the end of the send and reports it. Before
// that, the request's body belongs to the send.
func (x *exchange) sentWithin(d time.Duration) bool {
	select {
	case <-x.sent:
		return true
	default:
	}
	if d <= 0 {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-x.sent:
		return true
	case <-t.C:
		return false
	}
}
