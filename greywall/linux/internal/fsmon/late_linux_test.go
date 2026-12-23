package fsmon

import (
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
)

func isHeld(m *Monitor, pid int32) bool {
	held, _ := m.lateHeld(pid)
	return held
}

// exitedPID returns the pid of a process that has exited and been reaped.
func exitedPID(t *testing.T) int32 {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skip(err)
	}
	return int32(cmd.Process.Pid) //nolint:gosec // pid fits
}

func resolver(path string) func() (string, string, bool) {
	return func() (string, string, bool) { return path, "", true }
}

// A short-lived child's file events read before its fork is recorded are
// held, then emitted in order once the fork lands — not dropped as untracked.
func TestEventsOfExitedChildWaitForFork(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	const parent = int32(100)
	m.OnExec(parent, claudeID, 7, testUID)
	child := exitedPID(t)

	m.handleFanEvent(unix.FAN_CREATE, child, resolver("/home/dev/repo/a.txt"))
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt"))
	now := time.Now()
	if !m.drainLate(now) || len(sink.drain()) != 0 {
		t.Fatal("events emitted before the child was tracked")
	}
	if !isHeld(m, child) {
		t.Fatal("child's events not held")
	}

	m.forkRecorded(child, parent, 9, 7, testUID, 1)
	if m.drainLate(now) {
		t.Fatal("queue not drained once the fork was recorded")
	}
	var ops []string
	for _, f := range sink.drain() {
		ops = append(ops, f.Payload.Op)
	}
	if len(ops) != 2 || ops[0] != "create" || ops[1] != "unlink" {
		t.Fatalf("ops %v, want [create unlink]", ops)
	}
	if st := m.Stats(); st.Untracked != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// A process that never becomes tracked is dropped once the window passes,
// and counted as untracked; later events don't wait behind it any more.
func TestHeldEventsExpire(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	child := exitedPID(t)
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt"))
	if !m.drainLate(time.Now()) {
		t.Fatal("event not held")
	}
	if m.drainLate(time.Now().Add(lateWindow + time.Millisecond)) {
		t.Fatal("expired event still queued")
	}
	if len(sink.drain()) != 0 || m.Stats().Untracked != 1 || isHeld(m, child) {
		t.Fatalf("stats %+v held=%v", m.Stats(), isHeld(m, child))
	}
}

// A live untracked process isn't held: it is evaluated from /proc at once.
func TestLiveUntrackedProcessNotHeld(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	m.rt.lazy = map[lazyKey]struct{}{}                                                        // Start's
	m.handleFanEvent(unix.FAN_DELETE, int32(unix.Getpid()), resolver("/home/dev/repo/a.txt")) //nolint:gosec // pid fits
	if m.drainLate(time.Now()) || len(sink.drain()) != 0 || m.Stats().Untracked != 1 {
		t.Fatalf("stats %+v", m.Stats())
	}
}

// The eBPF source read the child's fork before the parent was tracked (so
// forkRecorded dropped it); the held event replays it once the parent the
// kernel named, by pid and start time, is tracked.
func TestHeldEventReplaysForkReadBeforeParent(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	const parent = int32(100)
	child := exitedPID(t)
	m.noteProc(parent, 0, 7, 0, testUID, 1) // the parent exec'd claude, then forked
	m.noteProc(child, parent, 9, 7, testUID, 2)
	m.forkRecorded(child, parent, 9, 7, testUID, 2) // parent not tracked yet: dropped
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt"))

	m.OnExec(parent, claudeID, 8, testUID) // another incarnation: no replay
	if !m.drainLate(time.Now()) {
		t.Fatal("replayed onto the wrong parent incarnation")
	}
	m.OnExec(parent, claudeID, 7, testUID)
	if m.drainLate(time.Now()) {
		t.Fatal("fork not replayed")
	}
	if f := sink.drain(); len(f) != 1 || f[0].Payload.Op != "unlink" || f[0].Local == nil || f[0].Local.Profile != "claude-code" {
		t.Fatalf("frames %+v", f)
	}
}

// fanotify read the child's exec after it was gone (no start time from
// /proc); the start time the eBPF source reported completes it.
func TestHeldEventAppliesExecOfGoneProcess(t *testing.T) {
	m, sink := newMon(t, anyProfile, testHome)
	m.ident = proc.NewResolver(false)
	m.resetLate()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	child := exitedPID(t)
	m.execPath(child, sh) // gone: remembered
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt"))
	if !m.drainLate(time.Now()) {
		t.Fatal("event released without the exec's start time")
	}
	m.noteProc(child, 0, 9, 0, testUID, 1)
	if m.drainLate(time.Now()) {
		t.Fatal("exec not applied")
	}
	if f := sink.drain(); len(f) != 1 || f[0].Payload.Op != "unlink" {
		t.Fatalf("frames %+v", f)
	}
}

// A child forked before its parent exec'd the profile's program (sh -c
// 'touch x & exec claude') kept the image it had: the parent's start time
// matches, but the fork isn't replayed onto the profile.
func TestForkBeforeParentExecNotReplayed(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	const parent = int32(100)
	child := exitedPID(t)
	m.noteProc(child, parent, 9, 7, testUID, 5) // fork at 5
	m.noteProc(parent, 0, 7, 0, testUID, 10)    // the parent's exec at 10
	m.OnExec(parent, claudeID, 7, testUID)      // tracked with the profile from its exec
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt"))
	m.drainLate(time.Now())
	if m.drainLate(time.Now().Add(lateWindow + time.Millisecond)) {
		t.Fatal("expired event still queued")
	}
	if f := sink.drain(); len(f) != 0 {
		t.Fatalf("child's events attributed to the profile: %+v", f)
	}
	if m.Tracked(child) {
		t.Fatal("child tracked")
	}
}

// An exec of a gone process is only applied to the incarnation noted near
// it: an old one isn't, when the pid is reused much later.
func TestStalePendingExecNotApplied(t *testing.T) {
	m, sink := newMon(t, anyProfile, testHome)
	m.ident = proc.NewResolver(false)
	m.resetLate()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	child := exitedPID(t)
	m.execPath(child, sh) // gone: remembered
	m.rt.lateMu.Lock()
	pe, ok := m.rt.pendingExec.get(child)
	pe.seen = pe.seen.Add(-time.Minute) // an earlier process with this pid
	m.rt.pendingExec.put(child, pe, time.Now())
	m.rt.lateMu.Unlock()
	if !ok {
		t.Fatal("exec not remembered")
	}
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt")) // nothing known yet: held
	if !isHeld(m, child) {
		t.Fatal("not held")
	}
	m.noteProc(child, 0, 9, 0, testUID, 1) // the reused pid's exec
	m.drainLate(time.Now())
	if f := sink.drain(); len(f) != 0 || m.Tracked(child) {
		t.Fatalf("stale exec applied: frames %+v", f)
	}
}

// A gone process whose fork is known and whose parent is settled and
// untracked can't become tracked: its events aren't held (nor resolved).
func TestUntrackedParentNotHeld(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	child := exitedPID(t)
	m.noteProc(child, 200, 9, 7, testUID, 1) // parent 200: not tracked, no recent note
	resolved := false
	m.handleFanEvent(unix.FAN_DELETE, child, func() (string, string, bool) {
		resolved = true
		return "/home/dev/repo/a.txt", "", true
	})
	if resolved || isHeld(m, child) || len(sink.drain()) != 0 || m.Stats().Untracked != 1 {
		t.Fatalf("resolved=%v held=%v stats %+v", resolved, isHeld(m, child), m.Stats())
	}
}

// A held event whose process turns out settled and untracked is released
// at once, not after its whole window.
func TestHeldEventReleasedWhenParentSettled(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.resetLate()
	child := exitedPID(t)
	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt")) // nothing known: held
	if !isHeld(m, child) {
		t.Fatal("not held")
	}
	m.noteProc(child, 200, 9, 7, testUID, 1) // its fork: from an untracked parent
	if m.drainLate(time.Now()) || m.Stats().Untracked != 1 {
		t.Fatalf("not released early: stats %+v", m.Stats())
	}
}

// Events of processes nothing is known about take at most lateUnknownMax
// places in the queue.
func TestUnknownHoldsBounded(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.resetLate()
	for i := range lateUnknownMax {
		if !m.holdLate(lateEvent{pid: int32(i + 1), path: "/x", deadline: time.Now().Add(lateWindow), unknown: true}) {
			t.Fatalf("unknown hold %d refused", i)
		}
	}
	if m.holdLate(lateEvent{pid: 99999, path: "/x", deadline: time.Now().Add(lateWindow), unknown: true}) {
		t.Fatal("unknown holds not bounded")
	}
	if !m.holdLate(lateEvent{pid: 99998, path: "/x", deadline: time.Now().Add(lateWindow)}) {
		t.Fatal("a known hold refused")
	}
}

// Notes live for two windows without a scan; a full generation rotates
// early and drops only the oldest one.
func TestNoteGenerations(t *testing.T) {
	var g noteGen[int]
	g.reset()
	t0 := time.Now()
	g.put(1, 1, t0)
	g.put(2, 2, t0.Add(lateWindow+time.Millisecond)) // rotates: 1 is previous
	if _, ok := g.get(1); !ok {
		t.Fatal("note dropped after one window")
	}
	g.put(3, 3, t0.Add(2*lateWindow+2*time.Millisecond)) // rotates again
	if _, ok := g.get(1); ok {
		t.Fatal("note kept past two windows")
	}
	if _, ok := g.get(2); !ok {
		t.Fatal("newer note dropped")
	}
	for i := range notesMax {
		g.put(int32(1000+i), i, t0.Add(2*lateWindow+3*time.Millisecond))
	}
	if _, ok := g.get(int32(1000 + notesMax - 1)); !ok {
		t.Fatal("newest note dropped on an early rotation")
	}
}

// fillLate fills the queue with events of another process.
func fillLate(t *testing.T, m *Monitor) {
	t.Helper()
	for i := 0; ; i++ {
		if i > lateMax {
			t.Fatal("queue never filled")
		}
		if !m.holdLate(lateEvent{pid: 1, path: "/x", deadline: time.Now().Add(time.Hour)}) {
			return
		}
	}
}

// With the queue full, a held process's next event is emitted at once if the
// process is tracked by then: out of order with its held events, not dropped.
func TestQueueFullEmitsTrackedHeldProcess(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	const parent = int32(100)
	m.OnExec(parent, claudeID, 7, testUID)
	child := exitedPID(t)

	m.handleFanEvent(unix.FAN_CREATE, child, resolver("/home/dev/repo/a.txt"))
	if !isHeld(m, child) {
		t.Fatal("child's event not held")
	}
	fillLate(t, m)
	m.forkRecorded(child, parent, 9, 7, testUID, 1)

	m.handleFanEvent(unix.FAN_DELETE, child, resolver("/home/dev/repo/a.txt"))
	frames := sink.drain()
	if len(frames) != 1 || frames[0].Payload.Op != "unlink" {
		t.Fatalf("frames %+v, want the unlink emitted", frames)
	}
	if st := m.Stats(); st.Untracked != 0 {
		t.Fatalf("event counted as untracked: %+v", st)
	}
}

// Held events belong to the process that had the pid when they were read. A
// live process that has the pid now is evaluated on its own (not queued
// behind them), and the held events are never released as its events.
func TestHeldEventsNotReleasedToNewProcess(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.resetLate()
	m.rt.lazy = map[lazyKey]struct{}{} // Start's
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := int32(cmd.Process.Pid) //nolint:gosec // pid fits
	info, err := proc.StatIdentity(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	// An earlier, exited process with this pid.
	if !m.holdLate(lateEvent{mask: unix.FAN_DELETE, pid: pid, start: info.StartTime + 1, path: "/home/dev/repo/old.txt", deadline: time.Now().Add(lateWindow)}) {
		t.Fatal("hold refused")
	}

	// Untracked: evaluated from /proc at once, not queued.
	m.handleFanEvent(unix.FAN_CREATE, pid, resolver("/home/dev/repo/new.txt"))
	if st := m.Stats(); st.Untracked != 1 || m.rt.lateCount.Load() != 1 {
		t.Fatalf("live process's event queued: stats %+v, held %d", st, m.rt.lateCount.Load())
	}

	// Tracked: emitted at once.
	m.OnExec(pid, claudeID, info.StartTime, testUID)
	m.handleFanEvent(unix.FAN_CREATE, pid, resolver("/home/dev/repo/new.txt"))
	frames := sink.drain()
	if len(frames) != 1 || frames[0].Payload.Path != "/home/dev/repo/new.txt" {
		t.Fatalf("frames %+v, want only the new process's create", frames)
	}

	// The old process's event isn't released as the new one's, and doesn't
	// wait for its deadline: the pid's entry is another process's.
	if m.drainLate(time.Now()) {
		t.Fatal("old process's event still queued")
	}
	if frames := sink.drain(); len(frames) != 0 {
		t.Fatalf("old process's event emitted as the new one's: %+v", frames)
	}
	if st := m.Stats(); st.Untracked != 2 {
		t.Fatalf("stats %+v, want the old event counted as untracked", st)
	}
}

// heldProbe records whether the pid still reads as held while each frame is
// emitted.
type heldProbe struct {
	recSink
	m    *Monitor
	pid  int32
	held []bool
}

func (s *heldProbe) FsEvent(f endpointwire.FsEventFrame) {
	s.held = append(s.held, isHeld(s.m, s.pid))
	s.recSink.FsEvent(f)
}

// A held event leaves the queue only after it is emitted, so a newer event of
// the process read meanwhile queues behind it instead of overtaking it.
func TestDrainEmitsBeforeReleasingHold(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.resetLate()
	const parent = int32(100)
	m.OnExec(parent, claudeID, 7, testUID)
	child := exitedPID(t)
	probe := &heldProbe{m: m, pid: child}
	m.sink = probe

	m.handleFanEvent(unix.FAN_CREATE, child, resolver("/home/dev/repo/a.txt"))
	m.forkRecorded(child, parent, 9, 7, testUID, 1)
	if m.drainLate(time.Now()) {
		t.Fatal("queue not drained")
	}
	if len(probe.held) != 1 || !probe.held[0] {
		t.Fatalf("held while emitting: %v, want [true]", probe.held)
	}
	if isHeld(m, child) {
		t.Fatal("hold not released after the emit")
	}
}
