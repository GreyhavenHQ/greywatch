package fsmon

import (
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
)

// File events from a process the monitor doesn't track yet and that /proc
// can no longer identify (it exited, or is a zombie) are held briefly instead
// of dropped. fanotify and the eBPF process source are separate streams read
// by separate goroutines, so for a short-lived process (rm, mv) either can
// run ahead:
//   - its file events can be read before its fork is recorded, and by then
//     lazyEval can't recover it from /proc;
//   - its fork can be read before its parent is tracked (forkRecorded finds
//     no parent and drops it), and its exec after it is gone (execPath can't
//     read its start time).
//
// So both streams leave short-lived notes of what they couldn't use (procNote:
// the kernel's fork / exec facts; pendingExecNote: the image fanotify
// reported), kept for two windows (noteGen),
// and draining a held event reconciles them: the exec is applied with the
// noted start time, or the fork is replayed when the parent the kernel named
// (pid and start) is now tracked. Held events keep their order and are
// released once the pid is tracked, or counted as untracked when lateWindow
// passes.
//
// A held event belongs to the process that had the pid when it was read, not
// to whoever has the pid later. It carries that process's start time when
// /proc still shows it (a zombie), and is released only to a tree entry with
// the same start. An event for a held pid that a live process now has is that
// new process's own: it isn't queued behind the old one's (see heldIncarnation).
const (
	lateWindow = 250 * time.Millisecond
	lateTick   = 10 * time.Millisecond
	lateMax    = 1024
	notesMax   = 1 << 15
)

// procNote is what the eBPF source reported about a process.
type procNote struct {
	ppid               int32 // fork only
	start, parentStart uint64
	uid                uint32
	forkAt, execAt     uint64 // kernel event times (0: not seen)
	forked             bool
	seen               time.Time
}

// pendingExecNote is an exec fanotify read after the process was gone.
type pendingExecNote struct {
	path  string
	id    engine.Identity
	valid bool
	owned bool // a local profile may own the image: its events are worth holding
	seen  time.Time
}

// noteGen keeps notes for two windows without scanning: each window the
// current generation becomes the previous one and the old previous one is
// dropped whole. A lookup checks both. A full current generation rotates
// early, so a fork storm drops only the oldest notes, never all of them.
type noteGen[V any] struct {
	cur, prev map[int32]V
	rotated   time.Time
}

func (g *noteGen[V]) reset() { g.cur, g.prev, g.rotated = map[int32]V{}, map[int32]V{}, time.Time{} }

func (g *noteGen[V]) get(pid int32) (V, bool) {
	if v, ok := g.cur[pid]; ok {
		return v, true
	}
	v, ok := g.prev[pid]
	return v, ok
}

func (g *noteGen[V]) put(pid int32, v V, now time.Time) {
	if g.cur == nil || now.Sub(g.rotated) > lateWindow || len(g.cur) >= notesMax {
		g.prev, g.cur, g.rotated = g.cur, map[int32]V{}, now
	}
	g.cur[pid] = v
}

func (g *noteGen[V]) del(pid int32) {
	delete(g.cur, pid)
	delete(g.prev, pid)
}

// noteProc records a fork (ppid != 0) or exec reported by the eBPF source.
func (m *Monitor) noteProc(pid, ppid int32, start, parentStart uint64, uid uint32, at uint64) {
	if start == 0 {
		return
	}
	now := time.Now()
	m.rt.lateMu.Lock()
	defer m.rt.lateMu.Unlock()
	n, _ := m.rt.notes.get(pid)
	if n.start != start {
		n = procNote{} // another incarnation of the pid
	}
	n.start, n.uid, n.seen = start, uid, now
	if ppid != 0 {
		n.ppid, n.parentStart, n.forked, n.forkAt = ppid, parentStart, true, at
	} else {
		n.execAt = at
	}
	m.rt.notes.put(pid, n, now)
}

// notePendingExec remembers the image of an exec read after the process was
// gone (execPath couldn't read its start time). The image is identified now,
// as for a live process, so a later drain doesn't resolve it again and the
// hold check knows whether a profile may own it.
func (m *Monitor) notePendingExec(pid int32, path string) {
	pe := pendingExecNote{path: path, seen: time.Now()}
	if m.ident != nil {
		pe.id, pe.valid = m.ident.ResolvePath(path)
	}
	pe.owned = pe.valid && m.mayBeOwned(pid, pe.id)
	m.rt.lateMu.Lock()
	defer m.rt.lateMu.Unlock()
	m.rt.pendingExec.put(pid, pe, pe.seen)
}

// mayBeOwned reports whether a local profile may own identity id for pid's
// user (from its eBPF note); true when the user isn't known and a layer
// source is installed.
func (m *Monitor) mayBeOwned(pid int32, id engine.Identity) bool {
	m.rt.lateMu.Lock()
	n, ok := m.rt.notes.get(pid)
	m.rt.lateMu.Unlock()
	if ok {
		return m.localProfileFor(n.uid, id) != ""
	}
	return m.hasLocal()
}

// holdWorthy reports whether events of pid, a process that is gone or a
// zombie and isn't tracked, may still become attributable, so holding them
// can pay off. Every short-lived process on the host passes here, so it
// answers from the notes (and, for a zombie, its parent pid in /proc) before
// the event's path is resolved:
//   - an exec of an image a profile may own, read after the process was gone;
//   - a fork whose parent is tracked, or was itself forked or exec'd in the
//     last notes window (its own tracking may still be on its way);
//   - nothing known yet (its fork not read): unknown, held with a smaller
//     budget (see holdLate).
//
// A process whose fork is known and whose parent is settled and untracked
// won't become tracked: it isn't held.
func (m *Monitor) holdWorthy(pid int32) (worthy, unknown bool) {
	m.rt.lateMu.Lock()
	n, noted := m.rt.notes.get(pid)
	pe, pending := m.rt.pendingExec.get(pid)
	m.rt.lateMu.Unlock()
	if pending && pe.owned && time.Since(pe.seen) <= 2*lateWindow {
		return true, false
	}
	ppid, parentStart := n.ppid, n.parentStart
	if !noted || !n.forked {
		info, err := proc.StatIdentity(int(pid))
		if err != nil || info.PPID == 0 {
			// Gone, its fork not noted (yet): unknown. An exec-only note
			// means its fork is older than the notes window: settled.
			return !noted, !noted
		}
		ppid, parentStart = int32(info.PPID), 0 //nolint:gosec // pid fits
	}
	if m.Tracked(ppid) {
		return true, false
	}
	m.rt.lateMu.Lock()
	pn, ok := m.rt.notes.get(ppid)
	m.rt.lateMu.Unlock()
	return ok && (parentStart == 0 || pn.start == parentStart), false
}

// reconcile records pid from the notes, for a held event whose process isn't
// tracked: its exec with the noted start time, else its fork when the parent
// the kernel named is the tracked incarnation.
func (m *Monitor) reconcile(pid int32) {
	m.rt.lateMu.Lock()
	n, ok := m.rt.notes.get(pid)
	pe, exec := m.rt.pendingExec.get(pid)
	parent, parentNoted := m.rt.notes.get(n.ppid)
	if ok && exec {
		// Consumed only once the start time is known; an earlier drain
		// leaves it for the note to arrive.
		m.rt.pendingExec.del(pid)
	}
	m.rt.lateMu.Unlock()
	if !ok || time.Since(n.seen) > 2*lateWindow {
		return
	}
	// An exec noted long before this incarnation's note belongs to an
	// earlier process with the same pid.
	if exec && pe.valid && pe.seen.Sub(n.seen).Abs() <= 2*lateWindow {
		if n.forked {
			m.replayFork(pid, n, parent, parentNoted)
		}
		m.OnExec(pid, pe.id, n.start, n.uid)
		return
	}
	if n.forked {
		m.replayFork(pid, n, parent, parentNoted)
	}
}

// replayFork inherits the parent's tracking for a fork the eBPF source read
// before the parent was tracked. The parent's start time, from the kernel,
// proves the fork came from the tracked incarnation; an exec of the parent
// after the fork (it became the app after forking the child, which kept the
// image it had: sh -c 'touch x & exec claude') refuses it.
func (m *Monitor) replayFork(pid int32, n, parent procNote, parentNoted bool) {
	if parentNoted && parent.start == n.parentStart && parent.execAt > n.forkAt {
		return
	}
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	if _, ok := m.tree[pid]; ok {
		return
	}
	p, ok := m.tree[n.ppid]
	if !ok || n.parentStart == 0 || p.start != n.parentStart {
		return
	}
	p.start, p.uid, p.birthNS, p.exitNS, p.exitedAt = n.start, n.uid, n.forkAt, 0, 0
	m.tree[pid] = p
}

type lateEvent struct {
	mask         uint64
	pid          int32
	start        uint64 // the process's start time; 0: unknown (it was gone, not a zombie)
	path, target string
	ts           int64
	deadline     time.Time
	unknown      bool   // held without knowing whether it can become tracked
	seq          uint64 // queue position, set by holdLate
}

// lateHold is what the queue holds for one pid: how many events, and the
// start time of the latest one.
type lateHold struct {
	n     int
	start uint64
}

// lateUnknownMax bounds the events held without knowing anything about their
// process, so a storm of short-lived processes elsewhere on the host leaves
// room in the queue for the ones that may become tracked.
const lateUnknownMax = lateMax / 4

// resetLate empties the queue (Start, tests).
func (m *Monitor) resetLate() {
	m.rt.lateMu.Lock()
	m.rt.late, m.rt.latePIDs, m.rt.lateKick, m.rt.lateUnknown = nil, map[int32]lateHold{}, make(chan struct{}, 1), 0
	m.rt.lateCount.Store(0)
	m.rt.notes.reset()
	m.rt.pendingExec.reset()
	m.rt.lateMu.Unlock()
}

// holdLate queues an event whose path is already resolved (the fanotify event
// fd doesn't outlive the callback). It reports false when the queue is full.
func (m *Monitor) holdLate(e lateEvent) bool {
	m.rt.lateMu.Lock()
	defer m.rt.lateMu.Unlock()
	if len(m.rt.late) >= lateMax || (e.unknown && m.rt.lateUnknown >= lateUnknownMax) {
		return false
	}
	if m.rt.latePIDs == nil {
		m.rt.latePIDs = map[int32]lateHold{}
	}
	m.rt.lateSeq++
	e.seq = m.rt.lateSeq
	m.rt.late = append(m.rt.late, e)
	h := m.rt.latePIDs[e.pid]
	h.n++
	if e.start != 0 {
		h.start = e.start
	}
	m.rt.latePIDs[e.pid] = h
	m.rt.lateCount.Add(1)
	if e.unknown {
		m.rt.lateUnknown++
	}
	select {
	case m.rt.lateKick <- struct{}{}:
	default:
	}
	return true
}

// lateHeld reports whether events for pid are being held, and the start time
// of the latest one (0: unknown): later events of that process must queue
// behind them to keep its order.
func (m *Monitor) lateHeld(pid int32) (bool, uint64) {
	if m.rt.lateCount.Load() == 0 {
		return false, 0 // the common case, without the lock
	}
	m.rt.lateMu.Lock()
	defer m.rt.lateMu.Unlock()
	h := m.rt.latePIDs[pid]
	return h.n > 0, h.start
}

// heldIncarnation reports whether an event for a held pid comes from the
// process whose events are held (held is their start time, 0: unknown), and
// the start time to queue it with. Held events are of a process /proc could
// no longer identify, so a live process with the pid now is a new one: its
// events take the normal path (lazyEval), not the queue. A zombie with another
// start time is also a new one. A gone process can't be told apart.
func heldIncarnation(pid int32, held uint64) (start uint64, same bool) {
	info, err := proc.StatIdentity(int(pid))
	switch {
	case err == nil && !unidentifiable(info):
		return 0, false
	case err == nil:
		start = info.StartTime
	}
	if start == 0 {
		return held, true
	}
	return start, held == 0 || held == start
}

// exitedStart is the start time to hold an exited process's event with: a
// zombie's, from /proc; 0 when it is gone.
func exitedStart(pid int32) uint64 {
	if info, err := proc.StatIdentity(int(pid)); err == nil {
		return info.StartTime
	}
	return 0
}

// trackedAs reports whether pid's tree entry is the incarnation that started
// at start (any entry when start is 0), and whether the pid's entry is
// another incarnation's, so the held process can't become tracked any more.
func (m *Monitor) trackedAs(pid int32, start uint64) (same, other bool) {
	m.treeMu.Lock()
	p, ok := m.tree[pid]
	m.treeMu.Unlock()
	if !ok {
		return false, false
	}
	if start == 0 || p.start == start {
		return true, false
	}
	return false, true
}

// lateLoop releases held events while any are queued.
func (m *Monitor) lateLoop(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			m.resetLate()
			return
		case <-m.rt.lateKick:
		}
		for m.drainLate(time.Now()) {
			select {
			case <-stop:
			case <-time.After(lateTick):
				continue
			}
			break
		}
	}
}

// drainLate emits the held events at the head of the queue whose process is
// now tracked and drops those past their deadline. It stops at the first
// event still waiting (order is kept) and reports whether any remain.
//
// An event is emitted before it leaves the queue: until then its pid still
// reads as held, so a newer event of the process read meanwhile queues behind
// it instead of being emitted first.
func (m *Monitor) drainLate(now time.Time) bool {
	for {
		m.rt.lateMu.Lock()
		if len(m.rt.late) == 0 {
			m.rt.lateMu.Unlock()
			return false
		}
		e := m.rt.late[0]
		m.rt.lateMu.Unlock()

		tracked := m.trackedCurrent(e.pid)
		if !tracked {
			m.reconcile(e.pid)
			tracked = m.trackedCurrent(e.pid)
		}
		same, other := m.trackedAs(e.pid, e.start)
		tracked = tracked && same
		// Waiting is only for a process that may still become tracked: one
		// that turned out settled and untracked, or whose pid another
		// process's entry now has, is released at once, so it doesn't hold
		// the queue for its whole window.
		if !tracked && !other && now.Before(e.deadline) {
			if worthy, _ := m.holdWorthy(e.pid); worthy {
				return true
			}
		}
		if tracked {
			m.emitFanOps(e.mask, e.pid, e.path, e.target, e.ts)
		} else {
			m.statSeen.Add(1)
			m.statUntracked.Add(1)
		}
		m.rt.lateMu.Lock()
		if len(m.rt.late) > 0 && m.rt.late[0].seq == e.seq { // not reset meanwhile
			m.rt.late = m.rt.late[1:]
			m.rt.lateCount.Add(-1)
			if e.unknown {
				m.rt.lateUnknown--
			}
			if h := m.rt.latePIDs[e.pid]; h.n <= 1 {
				delete(m.rt.latePIDs, e.pid)
			} else {
				h.n--
				m.rt.latePIDs[e.pid] = h
			}
		}
		m.rt.lateMu.Unlock()
	}
}
