package netcap

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// As the macOS NE's tlsrec: record
// the raw TLS bytes of a flow the owner's local layer wants bodies for but
// that is relayed without interception (a pinned client on the learned or
// static bypass, or MITM off), for the key-log tier: the owner's collector
// decrypts them with the keys the app writes (SSLKEYLOGFILE). Nothing
// changes on the wire.

// LocalKeylog is the key-log recording source.
type LocalKeylog struct {
	// On reports whether uid's key-log switch is on (off by default).
	On func(uid uint32) bool
	// Sink takes one chunk (or the end frame) of uid's recorded flow. It
	// must not block; false means it was not taken, and the recording of
	// that flow stops (a gap makes the rest undecryptable).
	Sink func(uid uint32, f endpointwire.TLSChunkFrame) bool
}

// SetLocalKeylog installs the key-log recording.
func (c *Capture) SetLocalKeylog(k LocalKeylog) { c.localKeylog.Store(&k) }

// recFlowMax bounds one flow's recording, as on macOS. recUserMax bounds a
// user's connections the collector holds at once: each holds up to about
// 16 MiB there (keylog.DefaultLimits, Conn.MaxPending) until it ends or
// idles out.
const (
	recFlowMax = 64 << 20
	recUserMax = 64
)

// recActive counts each user's recording slots. A slot is taken when a
// flow starts recording. It is freed when the flow ends if the collector
// never took a frame of it; otherwise when the collector lets the
// connection go (RecordingGone), so a refused end frame keeps the slot
// while the collector still holds the connection.
// Known limits: a collector stuck reading the key file (for example a lock on it) keeps its slots, so the user records nothing more until it
// goes on (it decrypts nothing meanwhile); and one frame sent between the
// gone check in add and the sink can still reach a let-go connection (the
// next frame stops the recorder; the sweep removes that connection).
type recActive struct {
	mu    sync.Mutex
	n     map[uint32]int
	conns map[string]recSlot // ConnID of each slot in use
}

type recSlot struct {
	uid  uint32
	gone *atomic.Bool // the recorder's: set when the slot is freed
}

func (a *recActive) acquire(uid uint32, connID string, gone *atomic.Bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.n == nil {
		a.n, a.conns = map[uint32]int{}, map[string]recSlot{}
	}
	if a.n[uid] >= recUserMax {
		return false
	}
	a.n[uid]++
	a.conns[connID] = recSlot{uid, gone}
	return true
}

// release frees connID's slot and stops its recorder (a later frame would
// open a connection the collector holds outside any slot); a slot already
// freed is left alone.
func (a *recActive) release(connID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.conns[connID]
	if !ok {
		return
	}
	delete(a.conns, connID)
	s.gone.Store(true)
	if a.n[s.uid]--; a.n[s.uid] <= 0 {
		delete(a.n, s.uid)
	}
}

// releaseUser frees every slot of uid and stops their recorders.
func (a *recActive) releaseUser(uid uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, s := range a.conns {
		if s.uid == uid {
			delete(a.conns, id)
			s.gone.Store(true)
		}
	}
	delete(a.n, uid)
}

// RecordingGone frees the recording slot of connID: uid's collector no
// longer holds that connection (it ended or idled out). Unknown or already
// freed IDs are ignored.
func (c *Capture) RecordingGone(connID string) { c.recording.release(connID) }

// RecordingsGone frees every recording slot of uid: its collector stopped
// (the key log went off), so it holds none of them.
func (c *Capture) RecordingsGone(uid uint32) { c.recording.releaseUser(uid) }

var recSeq atomic.Uint64

// tlsRecorder records one flow's TLS bytes into the owner's collector.
type tlsRecorder struct {
	sink    func(endpointwire.TLSChunkFrame) bool
	audit   func(reason audit.Reason, detail string)
	release func()
	head    endpointwire.TLSChunkFrame // fields every frame shares

	mu    sync.Mutex
	seq   [2]int
	total int
	lost  bool
	ended bool
	// handed: the collector took a frame, so it holds the connection and
	// frees the slot when it lets it go (F6). gone: the slot is free (the
	// collector let the connection go, or the key log went off); nothing
	// more is sent. Atomic: set under the collector's lock, which a sink
	// may hold while r.mu is held.
	handed bool
	gone   atomic.Bool
}

// startRecording returns a recorder for a relayed (not intercepted) TLS
// flow whose owner's layer wants the host's bodies and whose key log is on;
// nil otherwise.
func (f *flow) startRecording(id engine.Identity, host, proto string, ld profile.FlowDecision) *tlsRecorder {
	k := f.c.localKeylog.Load()
	if k == nil || k.On == nil || k.Sink == nil || proto != "tls" || !ld.Matched || !ld.CaptureBodies {
		return nil
	}
	f.mu.Lock()
	uid, known, session := f.uid, f.uidKnown, f.sessionID
	f.mu.Unlock()
	if !known || !k.On(uid) {
		return nil
	}
	connID := session + "/" + strconv.FormatUint(f.id, 10) + "/" + strconv.FormatUint(recSeq.Add(1), 10)
	tag := profile.Tag(ld.ProfileID, id)
	tag.UID = uid
	sink := k.Sink
	r := &tlsRecorder{
		sink:    func(fr endpointwire.TLSChunkFrame) bool { return sink(uid, fr) },
		release: func() { f.c.recording.release(connID) },
		audit: func(reason audit.Reason, detail string) {
			f.audit(reason, id, host, 0, detail)
		},
		head: endpointwire.TLSChunkFrame{
			ConnID:    connID,
			SessionID: session, Host: host,
			DestIP: f.dst.Addr().String(), DestPort: int(f.dst.Port()),
			Local: tag,
		},
	}
	if !f.c.recording.acquire(uid, connID, &r.gone) {
		f.audit(audit.KeylogDropped, id, host, 0, "too many recorded connections for this user; not recorded")
		return nil
	}
	return r
}

// add records the bytes of one direction (0 client->server, 1 the reverse).
// data is copied: the pump reuses its buffer.
func (r *tlsRecorder) add(dir int, data []byte) {
	if r == nil || len(data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lost || r.ended {
		return
	}
	if r.gone.Load() {
		r.loseLocked("the key-log collector closed the connection (idle, or the key log went off); recording stopped")
		return
	}
	if r.total+len(data) > recFlowMax {
		r.loseLocked("flow passed the recording bound")
		return
	}
	fr := r.head
	fr.TS, fr.Dir, fr.Seq, fr.Data = time.Now().UnixMilli(), dir, r.seq[dir], append([]byte(nil), data...)
	if !r.sink(fr) {
		r.loseLocked("key-log collector busy; recording stopped")
		return
	}
	r.handed = true
	r.seq[dir]++
	r.total += len(data)
}

// end sends the end frame (the flow closed), once. The slot is freed here
// only when the collector never took a frame (it holds nothing of the
// flow); otherwise the collector frees it when it lets the connection go,
// at the end frame or, if that frame is refused, at its idle sweep (F6).
func (r *tlsRecorder) end() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	r.ended = true
	if r.gone.Load() {
		return // the collector holds nothing of it any more
	}
	if !r.handed {
		if r.release != nil {
			r.release()
		}
		return
	}
	fr := r.head
	fr.TS, fr.End, fr.Lost, fr.Chunks = time.Now().UnixMilli(), true, r.lost, r.seq
	_ = r.sink(fr) // not taken: the collector sweeps the connection as idle
}

func (r *tlsRecorder) loseLocked(why string) {
	r.lost = true
	r.audit(audit.KeylogDropped, why)
}

// recorder returns the flow's recorder (nil when it records nothing).
func (f *flow) recorder() *tlsRecorder {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rec
}
