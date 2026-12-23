package keylog

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// Collector is the host side of the key-log tier: it takes the
// NE's TLSChunkFrames, keeps one Conn per recorded connection, reads the key
// file the apps write (SSLKEYLOGFILE), and emits each decrypted exchange as
// a local-only HTTP frame. Keys live only in memory (Index TTL); the key
// file is emptied as soon as it is read.
type Collector struct {
	mu    sync.Mutex
	path  string
	off   int64
	ix    *Index
	conns map[string]*flowConn
	lim   Limits
	// Idle closes a connection that got no chunk for this long; IdleOpen
	// one whose both directions decrypt (an idle HTTP/2 connection to an
	// AI API is common: closing it would lose the rest).
	Idle, IdleOpen time.Duration
	// Open opens the key file read-write (default: os.OpenFile of path). A
	// host that is not the file's owner (Linux: the root daemon reading a
	// user's file) sets it to an opener that refuses symlinks, other
	// owners and non-regular files, since the collector empties the file.
	Open func() (*os.File, error)
	// Gone, if set, is called (under the collector's lock, so it must not
	// call back into the collector) each time a connection leaves the
	// collector: its end frame came or it idled out. The recorder counts
	// its slots by it.
	Gone func(connID string)
	// The file Open returned, kept between reads: Open costs a user lookup
	// and a checked open, too much per chunk. Opened again on
	// ReadKeys every reopenEvery (the file may have been replaced).
	file            *os.File
	opened, lastTry time.Time
	emit            func(endpointwire.HTTPTxnFrame)
	report          func(audit.Event)
	now             func() time.Time
}

type flowConn struct {
	c       *Conn
	head    endpointwire.TLSChunkFrame
	next    [2]int
	last    time.Time
	waiting bool // last Feed/Retry wanted keys
	dead    bool
}

// NewCollector reads keys from path. emit gets each decrypted exchange,
// report each audit event.
func NewCollector(path string, emit func(endpointwire.HTTPTxnFrame), report func(audit.Event)) *Collector {
	return &Collector{
		path: path, ix: NewIndex(time.Hour), conns: map[string]*flowConn{}, lim: DefaultLimits,
		Idle: 2 * time.Minute, IdleOpen: 30 * time.Minute, emit: emit, report: report, now: time.Now,
	}
}

// Ingest takes one chunk frame from the NE.
func (k *Collector) Ingest(f endpointwire.TLSChunkFrame) {
	k.mu.Lock()
	defer k.mu.Unlock()
	rc := k.conns[f.ConnID]
	if rc == nil {
		if f.End {
			return
		}
		rc = &flowConn{c: k.newConn(), head: f}
		rc.head.Data = nil
		k.conns[f.ConnID] = rc
		if f.Seq != 0 {
			// The start was swept as idle (or never reached this
			// collector, e.g. the switch went on mid-flow): without the
			// handshake nothing decrypts. Report it once, drop the rest.
			rc.dead, rc.c = true, nil
			k.reportLocked(rc, audit.KeylogDropped,
				"the connection sent again after it was closed as idle (or its start was not recorded); the rest is not decrypted")
		}
	}
	rc.last = k.now()
	if f.End {
		if !rc.dead && !f.Lost && f.Chunks != rc.next {
			k.failLocked(rc, audit.KeylogError, "a recorded chunk is missing")
		}
		k.finishLocked(f.ConnID, rc, f.Lost)
		return
	}
	if rc.dead {
		return
	}
	if f.Dir < 0 || f.Dir > 1 || f.Seq != rc.next[f.Dir] {
		k.failLocked(rc, audit.KeylogError, "a recorded chunk is missing")
		return
	}
	rc.next[f.Dir]++
	txns, err := rc.c.Feed(Dir(f.Dir), f.Data)
	k.handleLocked(rc, txns, err)
}

// Safe runs one collector step (Ingest, ReadKeys, Sweep) and recovers a
// panic in it. The collector parses TLS records and HTTP that a monitored
// process or a server chooses, and the key file the user writes: a panic
// must end one connection, not the host (keylogctl, or the host app on macOS). When connID is
// set (the step was one of its frames) that connection's decryption ends
// (Fail). It returns the panic value and the stack taken where it was
// recovered (it still shows where the panic came from) for the caller to
// log; nil when the step ran. Every method unlocks k.mu by defer, so a
// panic leaves it free.
func (k *Collector) Safe(connID string, step func()) (p any, stack []byte) {
	defer func() {
		if p = recover(); p != nil {
			stack = debug.Stack()
			if connID != "" {
				k.Fail(connID, fmt.Sprintf("decryption failed (internal error: %v)", p))
			}
		}
	}()
	step()
	return nil, nil
}

// Fail ends the decryption of connID after an error the collector's own
// checks did not catch (Safe: a recovered panic): its buffers go, later
// frames are dropped, and the audit says why.
func (k *Collector) Fail(connID, detail string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if rc := k.conns[connID]; rc != nil && !rc.dead {
		k.failLocked(rc, audit.KeylogError, detail)
	}
}

// ECH candidates: sessions read from echSlack before the connection's
// first chunk on (the key file may be read before the NE's chunks arrive),
// at most echCandidates of them, newest first.
const (
	echSlack      = time.Minute
	echCandidates = 256
)

func (k *Collector) newConn() *Conn {
	c := NewConn(k.ix.Get, k.lim)
	since := k.now().Add(-echSlack)
	gen, tried := uint64(0), false
	c.Candidates = func() []*Secrets {
		// Nothing new since the last call: every candidate was tried.
		g := k.ix.Gen()
		if tried && g == gen {
			return nil
		}
		gen, tried = g, true
		return k.ix.Recent(since, echCandidates)
	}
	c.Used = k.ix.Forget
	return c
}

func (k *Collector) handleLocked(rc *flowConn, txns []Txn, err error) {
	if errors.Is(err, ErrNoKeys) {
		// The app writes the keys during the handshake; read what is new.
		k.readKeysLocked(false)
		var more []Txn
		more, err = rc.c.Retry()
		txns = append(txns, more...)
	}
	k.settleLocked(rc, txns, err)
}

// settleLocked emits what decrypted and records the connection's state.
func (k *Collector) settleLocked(rc *flowConn, txns []Txn, err error) {
	for _, t := range txns {
		k.emitLocked(rc, t)
	}
	rc.waiting = errors.Is(err, ErrNoKeys)
	switch {
	case err == nil, rc.waiting:
	case errors.Is(err, ErrUnsupported):
		k.failLocked(rc, audit.KeylogUnsupported, err.Error())
	default:
		k.failLocked(rc, audit.KeylogError, err.Error())
	}
}

func (k *Collector) finishLocked(id string, rc *flowConn, lost bool) {
	delete(k.conns, id)
	if k.Gone != nil {
		k.Gone(id)
	}
	if rc.dead {
		return
	}
	if rc.waiting {
		k.readKeysLocked(false)
		txns, err := rc.c.Retry()
		for _, t := range txns {
			k.emitLocked(rc, t)
		}
		if errors.Is(err, ErrNoKeys) {
			k.reportLocked(rc, audit.KeylogNoKeys, "the app wrote no keys for this connection (is SSLKEYLOGFILE set, was the app restarted?)")
			return
		}
	}
	if lost {
		// The NE dropped bytes: what decrypted so far is kept, nothing more.
		return
	}
	for _, t := range rc.c.Close() {
		k.emitLocked(rc, t)
	}
}

func (k *Collector) failLocked(rc *flowConn, reason audit.Reason, detail string) {
	rc.dead, rc.c = true, nil // free its buffers now; later chunks are dropped
	k.reportLocked(rc, reason, detail)
}

func (k *Collector) reportLocked(rc *flowConn, reason audit.Reason, detail string) {
	if k.report == nil {
		return
	}
	e := audit.Event{TS: k.now().UnixMilli(), Reason: reason, Host: rc.head.Host, Detail: detail}
	if t := rc.head.Local; t != nil {
		e.Profile, e.Exe = t.Profile, t.Exe
	}
	k.report(e)
}

func (k *Collector) emitLocked(rc *flowConn, t Txn) {
	if k.emit == nil {
		return
	}
	host := t.Host
	if host == "" {
		host = rc.head.Host
	}
	var tag *endpointwire.LocalTag
	if rc.head.Local != nil {
		cp := *rc.head.Local
		if rc.c != nil {
			cp.TLS = rc.c.KeyExchange()
		}
		tag = &cp
	}
	k.emit(endpointwire.HTTPTxnFrame{
		TS: k.now().UnixMilli(), Kind: endpointwire.HTTPTxnKind, SessionID: rc.head.SessionID, Local: tag,
		Payload: endpointwire.HTTPTxnPayload{
			Method: t.Method, Host: host, URI: t.URI, Proto: t.Proto, StatusCode: t.Status,
			DestIP: rc.head.DestIP, DestPort: rc.head.DestPort,
			RequestHeaders: t.RequestHeaders, ResponseHeaders: t.ResponseHeaders,
			RequestBody: t.RequestBody, RequestBodyTruncated: t.RequestTruncated, RequestBodyTail: t.RequestBodyTail,
			ResponseBody: t.ResponseBody, ResponseBodyTruncated: t.ResponseTruncated,
		},
	})
}

// ReadKeys reads new key-file lines; the host calls it every few seconds.
// Connections waiting for keys try again, so keys written after a
// connection's last chunk still decrypt it before it ends.
func (k *Collector) ReadKeys() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.readKeysLocked(true)
	for _, rc := range k.conns {
		if rc.waiting && !rc.dead {
			txns, err := rc.c.Retry()
			k.settleLocked(rc, txns, err)
		}
	}
}

// Opening through Open: again on ReadKeys after reopenEvery; after a
// failed open, from a chunk at most every retryEvery.
const (
	reopenEvery = 30 * time.Second
	retryEvery  = time.Second
)

// openLocked returns the key file through Open, kept open between reads.
// tick: called from ReadKeys (not per chunk).
func (k *Collector) openLocked(tick bool) *os.File {
	now := k.now()
	switch {
	case k.file != nil && (!tick || now.Sub(k.opened) < reopenEvery):
		return k.file
	case k.file == nil && !tick && now.Sub(k.lastTry) < retryEvery:
		return nil
	}
	var old os.FileInfo
	if k.file != nil {
		old, _ = k.file.Stat()
	}
	k.closeFileLocked()
	k.lastTry = now
	f, err := k.Open()
	if err != nil {
		return nil
	}
	if st, err := f.Stat(); err != nil || old == nil || !os.SameFile(old, st) {
		k.off = 0 // another file: read it from its start
	}
	k.file, k.opened = f, now
	return f
}

func (k *Collector) closeFileLocked() {
	if k.file != nil {
		_ = k.file.Close()
		k.file = nil
	}
}

// Close releases the key file kept open (Open). The collector can still
// be used: the next read opens it again.
func (k *Collector) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closeFileLocked()
}

// readKeysLocked adds the file's new complete lines to the index and, once
// it has read everything, empties the file so no key stays on disk. tick:
// called from ReadKeys (not per chunk).
func (k *Collector) readKeysLocked(tick bool) {
	var f *os.File
	if k.Open != nil {
		if f = k.openLocked(tick); f == nil {
			return
		}
	} else {
		// Common case: the file is empty (read and emptied before). One
		// stat, so a connection waiting for keys can call this per chunk.
		if st, err := os.Stat(k.path); err != nil || (st.Size() == 0 && k.off == 0) {
			return
		}
		var err error
		f, err = os.OpenFile(k.path, os.O_RDWR, 0) //nolint:gosec // the host's own key file
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
	}
	st, err := f.Stat()
	if err != nil {
		k.closeFileLocked() // the kept file went bad: open it again
		return
	}
	if st.Size() == 0 && k.off == 0 {
		return
	}
	if st.Size() < k.off { // emptied or replaced behind our back
		k.off = 0
	}
	// The file is the user's: a sparse or endless file must not make the
	// host read it whole (the Linux host is root). Read at most
	// maxRead per pass; a file past maxFile, or a read with no line end,
	// is dropped: emptied and reported.
	drop := func() {
		if f.Truncate(0) == nil {
			k.off = 0
		}
		if k.report != nil {
			k.report(audit.Event{
				TS: k.now().UnixMilli(), Reason: audit.KeylogDropped,
				Detail: fmt.Sprintf("key file emptied unread: %d bytes, over the read bound or no line end", st.Size()),
			})
		}
	}
	// Bound what is on disk, not the apparent size: a writer without
	// O_APPEND leaves a sparse hole as long as its offset.
	if allocated(st) > maxFile {
		drop()
		return
	}
	// Skip that hole without reading it. Only a hole up to the end (no
	// data at all): nothing a key writer leaves, so drop it.
	if k.off < st.Size() {
		d, noData := seekData(f, k.off)
		switch {
		case noData:
			drop()
			return
		case d > k.off:
			k.off = d
		}
	}
	if st.Size() > k.off {
		buf := make([]byte, min(st.Size()-k.off, maxRead))
		n, _ := f.ReadAt(buf, k.off)
		buf = buf[:n]
		// Where SEEK_DATA does not skip holes (APFS), skip zero runs as we
		// read, a bounded amount per pass.
		for skipped := 0; n > 0 && allZero(buf) && skipped < maxZeroSkip && st.Size() > k.off+int64(n); {
			k.off += int64(n)
			skipped += n
			buf = buf[:min(st.Size()-k.off, maxRead)]
			n, _ = f.ReadAt(buf, k.off)
			buf = buf[:n]
		}
		if allZero(buf) {
			return // still in a hole: go on from here next pass
		}
		if n == maxRead && lastNewline(buf) < 0 {
			drop()
			return
		}
		if i := lastNewline(buf); i >= 0 {
			// Drop NULs first: a non-O_APPEND writer leaves a hole of
			// them (any length) before its next line.
			k.ix.Add(bytes.NewReader(bytes.ReplaceAll(buf[:i+1], []byte{0}, nil)))
			k.off += int64(i + 1)
		}
	}
	// Caught up: empty the file. O_APPEND writers (Node) go on at the new
	// end; others keep their offset and leave a NUL hole (dropped above;
	// the file stays sparse). A line written between the Stat below and
	// the Truncate would be lost; the window is a system call wide.
	if st2, err := f.Stat(); err == nil && st2.Size() == k.off && k.off > 0 {
		if f.Truncate(0) == nil {
			k.off = 0
		}
	}
}

// Bounds on reading the key file (see readKeysLocked).
const (
	maxRead = 1 << 20
	maxFile = 64 << 20
)

// maxZeroSkip bounds the zero bytes read past per pass (see readKeysLocked).
const maxZeroSkip = 8 << 20

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Sweep closes connections idle for longer than Idle, or IdleOpen for one
// that decrypts in both directions: it costs little while idle, and once
// closed the rest of it cannot be decrypted.
func (k *Collector) Sweep() {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	for id, rc := range k.conns {
		idle := k.Idle
		if !rc.dead && !rc.waiting && rc.c.Established() {
			idle = max(idle, k.IdleOpen)
		}
		if rc.last.Before(now.Add(-idle)) {
			k.finishLocked(id, rc, false)
		}
	}
}

// Len is the number of open recorded connections.
func (k *Collector) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.conns)
}

func lastNewline(b []byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == '\n' {
			return i
		}
	}
	return -1
}
