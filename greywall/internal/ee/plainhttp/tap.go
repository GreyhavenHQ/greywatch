package plainhttp

import (
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/panics"
)

// DefaultMaxQueueBytes bounds the bytes one flow's Tap holds that its
// parser has not read yet.
const DefaultMaxQueueBytes = 2 << 20

// GlobalMaxQueueBytes bounds the unread bytes of all Taps together (the
// macOS network extension runs under a tight memory limit). A Feed past it
// stops that flow's parsing (backlog).
var GlobalMaxQueueBytes int64 = 32 << 20

var globalQueued atomic.Int64

// Tap runs a Parser off the relay's path. The relay calls Feed with each
// chunk it forwards (before forwarding a client chunk, so a response is
// never queued before its request), EOF when a direction ends and Close
// when the flow ends; none of them blocks. A goroutine parses the queued
// copies. Body bytes the parser does not keep are counted, not copied
// (Parser.SkipTo).
type Tap struct {
	p        *Parser
	maxQueue int
	onStop   func(StopReason, string)

	mu      sync.Mutex
	q       []entry
	qBytes  int
	pos     [2]int64 // stream offsets fed so far
	closed  bool
	backlog string // set by Feed when the queue overflowed

	stopped atomic.Bool
	skipTo  [2]atomic.Int64
	wake    chan struct{}
	done    chan struct{}
}

type entryKind uint8

const (
	entData entryKind = iota
	entSkip
	entEOF
)

type entry struct {
	kind entryKind
	dir  int
	data []byte
	n    int64
	at   time.Time
}

// NewTap starts a Tap. maxQueue <= 0 uses DefaultMaxQueueBytes. onStop (may
// be nil) is called once, from the Tap's goroutine, when parsing stops
// before the flow ended (Failure tells whether to audit it).
func NewTap(o Options, maxQueue int, onStop func(StopReason, string)) *Tap {
	if maxQueue <= 0 {
		maxQueue = DefaultMaxQueueBytes
	}
	t := &Tap{
		p: NewParser(o), maxQueue: maxQueue, onStop: onStop,
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
	go t.run()
	return t
}

// Feed queues a copy of one direction's chunk. Never blocks; a nil Tap is
// a no-op.
func (t *Tap) Feed(dir int, b []byte) {
	if t == nil || len(b) == 0 || t.stopped.Load() {
		return
	}
	now := time.Now()
	t.mu.Lock()
	if t.closed || t.stopped.Load() {
		t.mu.Unlock()
		return
	}
	pos := t.pos[dir]
	if s := t.skipTo[dir].Load(); s > pos {
		n := int64(len(b))
		if s-pos < n {
			n = s - pos
		}
		if k := len(t.q) - 1; k >= 0 && t.q[k].kind == entSkip && t.q[k].dir == dir {
			t.q[k].n += n
			t.q[k].at = now
		} else {
			t.q = append(t.q, entry{kind: entSkip, dir: dir, n: n, at: now})
		}
		pos += n
		b = b[n:]
	}
	if len(b) > 0 {
		if t.qBytes+len(b) > t.maxQueue {
			t.overflowLocked(strconv.Itoa(t.qBytes) + " bytes unread")
			return
		}
		if globalQueued.Add(int64(len(b))) > GlobalMaxQueueBytes {
			globalQueued.Add(-int64(len(b)))
			t.overflowLocked("all flows' unread bytes at the limit")
			return
		}
		t.q = append(t.q, entry{kind: entData, dir: dir, data: append([]byte(nil), b...), at: now})
		t.qBytes += len(b)
		pos += int64(len(b))
	}
	t.pos[dir] = pos
	t.mu.Unlock()
	t.signal()
}

// overflowLocked drops the queue and stops parsing. Called with mu held;
// unlocks it.
func (t *Tap) overflowLocked(detail string) {
	t.backlog = detail
	t.q = nil
	globalQueued.Add(-int64(t.qBytes))
	t.qBytes = 0
	t.stopped.Store(true)
	t.mu.Unlock()
	t.signal()
}

// EOF marks the end of one direction.
func (t *Tap) EOF(dir int) {
	if t == nil || t.stopped.Load() {
		return
	}
	t.mu.Lock()
	if !t.closed && !t.stopped.Load() {
		t.q = append(t.q, entry{kind: entEOF, dir: dir, at: time.Now()})
	}
	t.mu.Unlock()
	t.signal()
}

// Close ends the flow: the goroutine parses what is queued, emits what is
// left and exits. Idempotent.
func (t *Tap) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.signal()
}

// Done is closed when the goroutine exited (tests).
func (t *Tap) Done() <-chan struct{} { return t.done }

func (t *Tap) signal() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *Tap) run() {
	defer close(t.done)
	// The parser reads bytes a monitored process or a server chooses: a
	// panic stops this flow's parsing only (the relay goes on). t.mu is not
	// held while parsing.
	defer func() {
		if p := recover(); p != nil {
			panics.Log("plain HTTP reader", "parsing stopped", p)
			if t.p != nil {
				func() {
					defer func() { _ = recover() }() // the state may be broken
					t.p.abandon()
				}()
			}
			t.p = nil
			t.mu.Lock()
			t.stopped.Store(true)
			t.q = nil
			globalQueued.Add(-int64(t.qBytes))
			t.qBytes = 0
			t.mu.Unlock()
			if t.onStop != nil {
				t.onStop(StopFailed, fmt.Sprint(p))
			}
		}
	}()
	for range t.wake {
		t.mu.Lock()
		q, closed, backlog := t.q, t.closed, t.backlog
		t.q = nil
		globalQueued.Add(-int64(t.qBytes))
		t.qBytes = 0
		t.mu.Unlock()
		if backlog != "" {
			t.stop(StopBacklog, backlog)
			return
		}
		for _, e := range q {
			switch e.kind {
			case entData:
				t.p.Write(e.dir, e.data, e.at)
			case entSkip:
				t.p.Skip(e.dir, e.n, e.at)
			case entEOF:
				t.p.EOF(e.dir, e.at)
			}
			if r, _ := t.p.Stopped(); r != "" {
				break
			}
		}
		if r, d := t.p.Stopped(); r != "" {
			t.stop(r, d)
			return
		}
		t.skipTo[ClientToServer].Store(t.p.SkipTo(ClientToServer))
		t.skipTo[ServerToClient].Store(t.p.SkipTo(ServerToClient))
		if closed {
			t.p.Finish(time.Now())
			t.p = nil
			return
		}
	}
}

// stop ends parsing early: later chunks are not queued, the requests read
// so far are emitted and the parser's memory is let go (a
// stopped long-lived flow held it until it closed).
func (t *Tap) stop(r StopReason, detail string) {
	t.p.halt(r, detail) // no-op when the parser stopped itself
	t.p = nil
	t.mu.Lock()
	t.stopped.Store(true)
	t.q = nil
	globalQueued.Add(-int64(t.qBytes))
	t.qBytes = 0
	t.mu.Unlock()
	if t.onStop != nil {
		t.onStop(r, detail)
	}
}
