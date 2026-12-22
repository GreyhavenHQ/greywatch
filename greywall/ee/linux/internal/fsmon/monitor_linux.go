package fsmon

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

// runtime is the Linux plumbing: eBPF/proc connector + fanotify.
type runtime struct {
	mu      sync.Mutex
	fan     *fanotify
	pc      *procConnector
	bpf     *bpfProcMonitor
	stop    chan struct{}
	started bool
	seeding sync.Mutex
	seedQ   seedQueue // coalesced layer-change seeds
	// The sensitive-read source
	// (sensread_linux.go), or why it is off.
	sens    atomic.Pointer[sensReader]
	sensErr atomic.Pointer[string]
	// The local file rule
	// program (localfs_linux.go), or why it is off.
	local    atomic.Pointer[localEnforcer]
	localErr atomic.Pointer[string]

	lazyMu sync.Mutex
	lazy   map[lazyKey]struct{}

	// Held events of exited, not yet tracked processes (late_linux.go).
	lateMu      sync.Mutex
	late        []lateEvent
	latePIDs    map[int32]lateHold
	lateSeq     uint64
	lateKick    chan struct{}
	lateCount   atomic.Int32 // len(late), read without lateMu on the hot path
	lateUnknown int          // held events with lateEvent.unknown
	// Notes for reconciling them (late_linux.go).
	notes       noteGen[procNote]
	pendingExec noteGen[pendingExecNote]
}

// Start opens the kernel sources. Failures are reported through Status() —
// the daemon keeps running without fs monitoring, as the macOS app does when
// the ES extension lacks Full Disk Access.
func (m *Monitor) Start(o Options) error {
	m.startMu.Lock()
	defer m.startMu.Unlock()
	m.selfPID = int32(os.Getpid()) //nolint:gosec // pid fits
	m.rt.lazyMu.Lock()
	m.rt.lazy = map[lazyKey]struct{}{}
	m.rt.lazyMu.Unlock()
	m.resetLate()
	fan, err := openFanotify()
	if err != nil {
		m.setPhase(Phase{State: "failed", Reason: err.Error()})
		return err
	}
	// The optional events wanted now; marks
	// made below carry them.
	fan.optional = optionalBits(m.wantsOpen())
	roots := o.Roots
	if len(roots) == 0 {
		roots = discoverRoots()
	}
	marked := 0
	for _, root := range roots {
		if err := fan.markRoot(root); err != nil {
			logx.Logf(logx.FS, "skip %s: %v", root, err)
			continue
		}
		marked++
	}
	if marked == 0 {
		fan.close()
		m.setPhase(Phase{State: "failed", Reason: "no filesystem could be marked"})
		return os.ErrInvalid
	}
	// Each BPF object loads independently. Keep the connector and sweep as
	// fallbacks for kernels without the required tracing support.
	reason := ""
	bpf, err := openBPFProcMonitor()
	var pc *procConnector
	if err != nil {
		reason = "eBPF process source unavailable (" + err.Error() + "); using proc connector"
		pc, err = openProcConnector()
		if err != nil {
			reason += "; proc connector unavailable (" + err.Error() + "); using /proc sweep"
		}
	}
	// Reads under the sensitive
	// paths, with their access, for the local layers.
	var sens *sensReader
	if src := m.local.Load(); src != nil && src.fn != nil {
		var sensErr error
		var shared *ebpf.Map
		if bpf != nil {
			shared = bpf.objects.Events
		}
		if sens, sensErr = openSensReader(shared); sensErr != nil {
			msg := "off: " + sensErr.Error()
			m.rt.sensErr.Store(&msg)
			logx.Logf(logx.FS, "sensitive-read source unavailable: %v", sensErr)
		}
	}
	// The local file rules in
	// the kernel, for the local layers.
	var local *localEnforcer
	if src := m.local.Load(); src != nil && src.fn != nil {
		var localErr error
		if local, localErr = openLocalEnforcer(); localErr != nil {
			msg := localErr.Error()
			m.rt.localErr.Store(&msg)
			logx.Logf(logx.FS, "local file rule enforcement unavailable: %v", localErr)
		}
	}
	m.rt.mu.Lock()
	m.rt.fan, m.rt.pc, m.rt.bpf, m.rt.started = fan, pc, bpf, true
	m.rt.stop = make(chan struct{})
	stop := m.rt.stop
	m.rt.mu.Unlock()
	// A change while fanotify was opening found no group to update.
	m.UpdateSubscriptions()

	switch {
	case bpf != nil:
		bpf.running = true
		go bpf.run(m, stop)
	case pc != nil:
		pc.done = make(chan struct{})
		go pc.run(m)
	default:
		go m.sweepLoop(stop)
	}
	if sens != nil {
		sens.running = true
		m.rt.sens.Store(sens)
		m.sensOn.Store(true)
		go sens.run(m, stop)
	}
	if local != nil {
		local.running = true
		m.rt.local.Store(local)
		go local.run(m, stop)
	}
	go m.janitor(stop)
	go m.lateLoop(stop)
	fan.done = make(chan struct{})
	go fan.run(m.handleFanEvent)
	m.seedTree()
	m.setPhase(Phase{State: "active", Reason: reason})
	sensKind := "off"
	if sens != nil {
		sensKind = sens.kind
	}
	localKind := "off"
	if local != nil {
		localKind = "bpf_lsm"
	}
	logx.Logf(logx.FS, "filesystem monitor active (%d filesystem(s), rename=%v, ebpf=%v, connector=%v, sensitive reads=%s, local rules=%s)", marked, fan.rename, bpf != nil, pc != nil, sensKind, localKind)
	return nil
}

// janitor prunes exit tombstones.
func (m *Monitor) janitor(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			m.reapThreadGroups()
			m.PruneExited()
		}
	}
}

// sweepInterval paces the /proc sweep used when the proc connector is
// unavailable.
const sweepInterval = 2 * time.Second

// sweepLoop reconciles the tree against /proc: tracked pids that vanished are
// pruned, and untracked children of tracked parents inherit (a fork that has
// not exec'd). Exec is covered live by fanotify FAN_OPEN_EXEC.
func (m *Monitor) sweepLoop(stop <-chan struct{}) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			m.sweep()
		}
	}
}

func (m *Monitor) sweep() {
	live := map[int32]proc.Info{}
	for _, pid := range proc.ListPIDs() {
		if info, err := proc.Stat(pid); err == nil {
			live[int32(pid)] = info //nolint:gosec // pid fits
		}
	}
	now := nowMillis()
	m.treeMu.Lock()
	for pid, pi := range m.tree {
		if info, ok := live[pid]; (!ok || info.StartTime != pi.start) && pi.exitedAt == 0 {
			pi.exitedAt = now
			m.tree[pid] = pi
		}
	}
	m.treeMu.Unlock()
	for pid, info := range live {
		if m.Live(pid) || pid == m.selfPID {
			continue
		}
		if m.Tracked(int32(info.PPID)) { //nolint:gosec // pid fits
			m.OnFork(pid, int32(info.PPID), info.StartTime, info.UID) //nolint:gosec // pid fits
		}
	}
}

// Stop closes the kernel sources.
// optionalBits maps wantsOpen to fanotify bits.
func optionalBits(open bool) uint64 {
	if open {
		return unix.FAN_OPEN
	}
	return 0
}

// UpdateSubscriptions applies the optional events the local layers need now.
func (m *Monitor) UpdateSubscriptions() {
	// One at a time, computed under the lock, so a stale answer is never
	// applied last.
	m.subMu.Lock()
	defer m.subMu.Unlock()
	m.rt.mu.Lock()
	fan := m.rt.fan
	m.rt.mu.Unlock()
	if fan == nil {
		return
	}
	open := m.wantsOpen()
	if err := fan.setOptional(optionalBits(open)); err != nil {
		logx.Logf(logx.FS, "fanotify optional events: %v", err)
		return
	}
	logx.Logf(logx.FS, "fanotify optional events: open=%v", open)
}

func (m *Monitor) Stop() {
	m.rt.mu.Lock()
	fan, pc, bpf, stop := m.rt.fan, m.rt.pc, m.rt.bpf, m.rt.stop
	m.rt.fan, m.rt.pc, m.rt.bpf, m.rt.stop, m.rt.started = nil, nil, nil, nil, false
	m.rt.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	m.sensOn.Store(false)
	if sens := m.rt.sens.Swap(nil); sens != nil {
		sens.close()
	}
	if local := m.rt.local.Swap(nil); local != nil {
		local.close()
	}
	if bpf != nil {
		bpf.close()
	}
	if pc != nil {
		pc.close()
	}
	if fan != nil {
		fan.close()
	}
	m.setPhase(Phase{State: "stopped"})
}

// seedTree evaluates every running process against the local layers.
func (m *Monitor) seedTree() {
	m.rt.seeding.Lock()
	defer m.rt.seeding.Unlock()
	m.seedTreeLocked()
}

// seedTreeLocked is seedTree with rt.seeding held (seedQueue).
func (m *Monitor) seedTreeLocked() {
	if m.ident == nil {
		return
	}
	var rows []seedRow
	for _, pid := range proc.ListPIDs() {
		if r, ok := m.evalExec(int32(pid)); ok { //nolint:gosec // pid fits
			rows = append(rows, r)
		}
	}
	// Running children of a user profile's
	// process take that profile, parent first.
	m.seedInherit(rows)
}

// LocalLayersChanged is the local layers' change hook: the optional events, and a new tree seed, so a profile
// added or changed reaches the processes that run already.
func (m *Monitor) LocalLayersChanged() {
	m.UpdateSubscriptions()
	if sens := m.rt.sens.Load(); sens != nil {
		sens.requestRefresh()
	}
	if local := m.rt.local.Load(); local != nil {
		local.requestRefresh()
	}
	m.rt.mu.Lock()
	started := m.rt.started
	m.rt.mu.Unlock()
	if started {
		// One walk at a time, at most one waiting, however many
		// saves come in.
		m.rt.seedQ.kick(&m.rt.seeding, m.seedTreeLocked)
	}
}

// trackCheckTTL is how long a /proc incarnation check holds (ms).
const trackCheckTTL = 1000

// execPath (un)tracks pid from the image path the kernel reported at exec.
func (m *Monitor) execPath(pid int32, path string) {
	if pid == m.selfPID || m.ident == nil {
		return
	}
	// /proc, not the eBPF note: a setuid() before this exec leaves the
	// note's uid stale.
	info, err := proc.Stat(int(pid))
	if err != nil {
		// Gone already: its start time may still come from the eBPF source.
		m.notePendingExec(pid, path)
		return
	}
	id, valid := m.ident.ResolvePath(path)
	if !valid {
		return
	}
	m.inheritParent(pid, info)
	m.OnExec(pid, id, info.StartTime, info.UID)
}

// evalExec resolves pid's current image and (un)tracks it. It returns the process for seedInherit (ok: evaluated).
func (m *Monitor) evalExec(pid int32) (seedRow, bool) {
	if pid == m.selfPID || m.ident == nil {
		return seedRow{}, false
	}
	info, err := proc.Stat(int(pid))
	if err != nil {
		return seedRow{}, false
	}
	id, valid := m.ident.Resolve(int(pid))
	if !valid {
		// A zombie leader can have live workers and no /proc/<tgid>/exe.
		if m.trackedCurrent(pid) && liveThreadGroup(pid) {
			return seedRow{}, false
		}
		m.OnExit(pid)
		return seedRow{}, false
	}
	m.inheritParent(pid, info)
	m.OnExec(pid, id, info.StartTime, info.UID)
	return seedRow{pid: pid, ppid: int32(info.PPID), start: info.StartTime, uid: info.UID, id: id}, true //nolint:gosec // Linux pid_t fits int32
}

// evalExecKnown is evalExec for an exec the eBPF source reported with the
// process's start time and uid: one /proc/<pid>/stat read confirms the
// identity read belongs to that incarnation, instead of two full /proc
// reads.
func (m *Monitor) evalExecKnown(pid int32, start uint64, uid uint32) {
	if pid == m.selfPID || m.ident == nil {
		return
	}
	id, valid := m.ident.Resolve(int(pid))
	info, err := proc.StatIdentity(int(pid))
	if err != nil || info.StartTime != start {
		return // gone, or the pid is another process now
	}
	if !valid {
		if m.trackedCurrent(pid) && liveThreadGroup(pid) {
			return
		}
		m.OnExit(pid)
		return
	}
	info.UID = uid
	m.inheritParent(pid, info)
	m.OnExec(pid, id, start, uid)
}

func (m *Monitor) handleProcEvent(ev procEvent) {
	switch ev.what {
	case procEventExec:
		if ev.pid != ev.tgid {
			return // thread exec'ing: the tgid re-evaluates via its own event
		}
		// The fanotify exec event already identified the image; this pass adds
		// the interpreter script from the (now current) argv when the process
		// is still around. A gone process keeps its path-based identity.
		if ev.start != 0 {
			m.evalExecKnown(ev.tgid, ev.start, ev.uid)
		} else if _, err := proc.Stat(int(ev.tgid)); err == nil {
			m.evalExec(ev.tgid)
		}
		if m.execHook != nil {
			m.execHook(ev.tgid, ev.start)
		}
	case procEventFork:
		if ev.pid != ev.tgid {
			return // thread creation, not a new process
		}
		info, err := proc.Stat(int(ev.tgid))
		if err == nil {
			m.forkRecorded(ev.tgid, ev.ptgid, info.StartTime, 0, info.UID, ev.at)
		} else {
			m.treeMu.Lock()
			parent := m.tree[ev.ptgid]
			m.treeMu.Unlock()
			m.forkRecorded(ev.tgid, ev.ptgid, 0, 0, parent.uid, ev.at)
		}
	case procEventExit:
		if !liveThreadGroup(ev.tgid) {
			m.exitRecorded(ev.tgid, 0, ev.at)
			if m.exitHook != nil { // connector time is not boot time
				m.exitHook(ev.tgid, 0, 0)
			}
		}
	}
}

// handleFanEvent is the capture hot path. Untracked pids are dropped before
// the path is resolved (open_by_handle_at + readlink), which is what keeps a
// filesystem-wide mark affordable.
func (m *Monitor) handleFanEvent(mask uint64, pid int32, resolve func() (string, string, bool)) {
	if mask&unix.FAN_Q_OVERFLOW != 0 {
		m.statOverflow.Add(1)
		return
	}
	if pid == m.selfPID {
		return
	}
	if mask&unix.FAN_OPEN_EXEC != 0 {
		// Exec: identify the image the kernel reports (not /proc/<pid>/exe,
		// which still shows the previous program and may vanish with a
		// short-lived process before we look).
		// The kernel opens a dynamic program's ELF loader
		// for exec too, after the program: that open is not the image (a
		// short-lived process was named after ld-linux, device test
		// 2026-11-30). A loader run directly is found from /proc by the
		// process source.
		if path, _, ok := resolve(); ok && !isELFLoader(path) {
			m.execPath(pid, path)
		}
		mask &^= unix.FAN_OPEN_EXEC | unix.FAN_OPEN // an exec's open of its image is not an access
		if mask&^unix.FAN_ONDIR == 0 {
			return
		}
	}
	ts := time.Now().UnixMilli()
	// The path is resolved at most once: a held event that can't be queued
	// takes the normal path below with it.
	var path, target string
	resolved, ok := false, false
	res := func() bool {
		if !resolved {
			path, target, ok = resolve()
			ok, resolved = ok && path != "", true
		}
		return ok
	}
	if held, heldStart := m.lateHeld(pid); held {
		if start, same := heldIncarnation(pid, heldStart); same {
			// Earlier events of this process are held; keep the order.
			if !res() {
				return
			}
			if m.holdLate(lateEvent{mask: mask, pid: pid, start: start, path: path, target: target, ts: ts, deadline: time.Now().Add(lateWindow)}) {
				return
			}
			// Queue full: emit now if the process is tracked, before its
			// held events. A reorder beats dropping it.
		}
	}
	if !m.trackedCurrent(pid) {
		tracked, exited := m.lazyEval(pid)
		if !tracked {
			// An exited process may still be recorded by the process
			// source (its fork precedes these events in the kernel): hold,
			// don't drop — if it can still become tracked (decided before
			// the path is resolved).
			if exited {
				if worthy, unknown := m.holdWorthy(pid); worthy && res() {
					if m.holdLate(lateEvent{mask: mask, pid: pid, start: exitedStart(pid), path: path, target: target, ts: ts, deadline: time.Now().Add(lateWindow), unknown: unknown}) {
						return
					}
					// The queue is full, so an
					// event that could still have been attributed is lost.
					m.statLateDropped.Add(1)
				}
			}
			m.statSeen.Add(1)
			m.statUntracked.Add(1)
			return
		}
	}
	// Drop what the process's layer does not
	// use before paying for the path.
	if mask = m.localMask(pid, mask); mask&^unix.FAN_ONDIR == 0 {
		m.statSeen.Add(1)
		m.statFiltered.Add(1)
		return
	}
	if !res() {
		return
	}
	m.emitFanOps(mask, pid, path, target, ts)
}

// localMask strips FAN_OPEN from a record of a process whose user's layer
// does not report reads: the subscription is for every user, so without
// this every open of every user process would be resolved and then
// filtered.
func (m *Monitor) localMask(pid int32, mask uint64) uint64 {
	if mask&unix.FAN_OPEN == 0 {
		return mask
	}
	m.treeMu.Lock()
	pi, ok := m.tree[pid]
	m.treeMu.Unlock()
	if !ok {
		return mask
	}
	if l := m.localLayer(pi.uid); l == nil || !l.WantsReads() {
		mask &^= unix.FAN_OPEN
	}
	return mask
}

// emitFanOps emits one fs event per operation bit of a fanotify record.
func (m *Monitor) emitFanOps(mask uint64, pid int32, path, target string, ts int64) {
	isDir := mask&unix.FAN_ONDIR != 0
	emit := func(op, access string, tgt string) {
		m.OnFsEvent(pid, op, path, tgt, access, isDir, ts)
	}
	// A sensitive read of the
	// eBPF source (local only, with its access).
	if mask&maskSens != 0 {
		access := "read"
		if mask&maskSensReadWrite != 0 {
			access = "readwrite"
		}
		m.onFsEvent(pid, "open", path, "", access, false, ts, true)
		return
	}
	// A folder or file made or moved at a sensitive path (or above one):
	// the sensitive-read selection is built again (new inodes).
	if mask&(unix.FAN_CREATE|unix.FAN_RENAME|unix.FAN_MOVED_FROM|unix.FAN_MOVED_TO) != 0 {
		if sens := m.rt.sens.Load(); sens != nil && (sens.wants(path) || sens.wants(target)) {
			sens.requestRefresh()
		}
		if local := m.rt.local.Load(); local != nil && (local.wants(path) || local.wants(target)) {
			local.requestRefresh()
		}
	}
	// fanotify merges an object's pending notifications into one record with
	// several mask bits (OPEN|MODIFY|CLOSE_WRITE for a quick write), and ES
	// delivers those as separate events — so emit one op per bit.
	if mask&(unix.FAN_RENAME|unix.FAN_MOVED_FROM) != 0 {
		emit("rename", "", target)
	}
	if mask&unix.FAN_CREATE != 0 {
		switch {
		case isDir:
			emit("mkdir", "", "")
		case isSymlink(path):
			emit("symlink", "", "")
		default:
			emit("create", "", "")
		}
	}
	if mask&unix.FAN_DELETE != 0 {
		emit("unlink", "", "")
	}
	if mask&unix.FAN_OPEN != 0 {
		emit("open", "", "")
	}
	if mask&unix.FAN_CLOSE_WRITE != 0 {
		emit("write", "", "")
	}
	if mask&unix.FAN_ATTRIB != 0 {
		emit("setattr", "", "")
	}
}

// lazyEval handles the ordering gap between the two kernel streams: fanotify
// can deliver a short-lived child's first file events before the connector's
// fork/exec for it has been processed. On first sight of an untracked pid it
// evaluates the process synchronously — its current image (exec), or, for a
// not-yet-exec'd fork sharing the parent's image, inheritance — and remembers
// the (pid, start) so each process is evaluated this way at most once.
// exited reports that /proc can't identify the process any more (it has
// exited, or is a zombie), so the process source may still have to record it.
func (m *Monitor) lazyEval(pid int32) (tracked, exited bool) {
	info, err := proc.StatIdentity(int(pid))
	if err != nil || unidentifiable(info) {
		return false, true
	}
	key := lazyKey{pid, info.StartTime}
	m.rt.lazyMu.Lock()
	if _, seen := m.rt.lazy[key]; seen {
		m.rt.lazyMu.Unlock()
		return false, false
	}
	if len(m.rt.lazy) >= lazyMax {
		m.rt.lazy = map[lazyKey]struct{}{}
	}
	m.rt.lazy[key] = struct{}{}
	m.rt.lazyMu.Unlock()

	m.evalExec(pid)
	if m.Live(pid) {
		return true, false
	}
	ppid := int32(info.PPID) //nolint:gosec // pid fits
	if !m.Live(ppid) {
		return false, exitedNow(pid)
	}
	// Same image as the tracked parent → a fork that hasn't exec'd: inherit.
	childExe, _, err1 := proc.Exe(int(pid))
	parentExe, _, err2 := proc.Exe(int(ppid))
	if err1 != nil || err2 != nil || childExe != parentExe {
		return false, exitedNow(pid)
	}
	m.OnFork(pid, ppid, info.StartTime, info.UID)
	return m.Live(pid), false
}

// unidentifiable reports a process /proc can no longer identify: a zombie or
// a dead one (its image link is gone).
func unidentifiable(info proc.Info) bool { return info.State == "Z" || info.State == "X" }

// exitedNow re-checks a process that couldn't be evaluated: it may have
// exited meanwhile.
func exitedNow(pid int32) bool {
	info, err := proc.StatIdentity(int(pid))
	return err != nil || unidentifiable(info)
}

type lazyKey struct {
	pid   int32
	start uint64
}

const lazyMax = 4096

func isSymlink(path string) bool {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFLNK
}

// Recover a missed fork only while the parent still has the tracked incarnation.
func (m *Monitor) inheritParent(pid int32, info proc.Info) {
	if m.Live(pid) {
		return
	}
	parent, err := proc.StatIdentity(info.PPID) // only its start time is used
	if err != nil {
		return
	}
	m.treeMu.Lock()
	prior, ok := m.tree[int32(info.PPID)] //nolint:gosec // Linux pid_t fits int32
	if ok && prior.start == parent.StartTime && prior.exitedAt == 0 {
		prior.start, prior.uid = info.StartTime, info.UID
		m.tree[pid] = prior
	}
	m.treeMu.Unlock()
}

// Validate only tracked pids against the current incarnation. A missing process
// can still have queued events, but a reused pid must never inherit a tombstone.
//
// A live entry /proc confirmed less
// than trackCheckTTL ago is taken as current without reading /proc again;
// with the local layer every user process is tracked, and this read on
// every event was the largest monitor cost. A pid is reused only after its
// process exits; an exit the process source records tombstones the entry
// (exitedAt), which forces the check. So a stale entry passes only if the
// exit is missed (lost eBPF events are reconciled from /proc) and the pid
// space wraps within the TTL.
func (m *Monitor) trackedCurrent(pid int32) bool {
	now := nowMillis()
	m.treeMu.Lock()
	p, ok := m.tree[pid]
	m.treeMu.Unlock()
	if !ok {
		return false
	}
	if p.start != 0 && p.exitedAt == 0 && p.checkedStart == p.start && now-p.checkedAt < trackCheckTTL {
		return true
	}
	info, err := proc.StatIdentity(int(pid))
	if err == nil && info.StartTime == p.start && p.start != 0 {
		m.treeMu.Lock()
		if current, found := m.tree[pid]; found && current.start == p.start {
			current.checkedStart, current.checkedAt = current.start, now
			m.tree[pid] = current
		}
		m.treeMu.Unlock()
		return true
	}
	if err == proc.ErrGone && p.start != 0 {
		m.OnExit(pid)
		return true
	}
	m.treeMu.Lock()
	if current, found := m.tree[pid]; found && current.start == p.start {
		delete(m.tree, pid)
	}
	m.treeMu.Unlock()
	return false
}

// A connector EXIT describes one thread, including the leader. Retain the
// process until no non-zombie thread remains.
func liveThreadGroup(pid int32) bool {
	dir := filepath.Join(proc.Root, strconv.Itoa(int(pid)), "task")
	tasks, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, task := range tasks {
		data, err := os.ReadFile(filepath.Join(dir, task.Name(), "stat")) //nolint:gosec // procfs path
		if err != nil {
			continue
		}
		i := bytes.LastIndexByte(data, ')')
		if i >= 0 && len(data) > i+2 && data[i+2] != 'Z' && data[i+2] != 'X' {
			return true
		}
	}
	return false
}

func (m *Monitor) reapThreadGroups() {
	m.treeMu.Lock()
	active := make(map[int32]procInfo)
	for pid, p := range m.tree {
		if p.exitedAt == 0 {
			active[pid] = p
		}
	}
	m.treeMu.Unlock()
	for pid, p := range active {
		info, err := proc.StatIdentity(int(pid))
		if err == nil && info.StartTime == p.start &&
			(info.State != "Z" || liveThreadGroup(pid)) {
			continue
		}
		m.treeMu.Lock()
		if current, ok := m.tree[pid]; ok && current.start == p.start && current.exitedAt == 0 {
			current.exitedAt = nowMillis()
			m.tree[pid] = current
		}
		m.treeMu.Unlock()
	}
}

// localProc passes a process's tree entry to the local file rule program.
func (r *runtime) localProc(pid int32, pi procInfo) {
	if e := r.local.Load(); e != nil {
		e.procChanged(pid, pi)
	}
}

// localClaim claims a Watch match for a captured event's row: false when
// the kernel's local file rules reported it already.
func (r *runtime) localClaim(start uint64, class, path string) bool {
	e := r.local.Load()
	i := slices.Index(fsClasses[:], class)
	return e == nil || i < 0 || e.claim(start, i, path)
}

// localEnforcing reports whether the local file rule program runs.
func (r *runtime) localEnforcing() bool { return r.local.Load() != nil }

// localStatus is the local file rule program's state for Stats.
func (r *runtime) localStatus() *LocalEnforceStats {
	if e := r.local.Load(); e != nil {
		s := e.status()
		return &s
	}
	if msg := r.localErr.Load(); msg != nil {
		s := localEnforceStatusOff(*msg)
		return &s
	}
	return nil
}

// sensStatus is the sensitive-read source's state for Stats.
func (r *runtime) sensStatus() (string, uint64, uint64) {
	if sens := r.sens.Load(); sens != nil {
		return sens.status()
	}
	if e := r.sensErr.Load(); e != nil {
		return *e, 0, 0
	}
	return "", 0, 0
}

// isELFLoader reports whether path is a system ELF loader (PT_INTERP):
// glibc's ld-linux*.so*, ld64.so*, musl's ld-musl-*.so*, under /lib or
// /usr/lib (and their 32/64 and multiarch folders).
func isELFLoader(path string) bool {
	if !strings.HasPrefix(path, "/lib") && !strings.HasPrefix(path, "/usr/lib") {
		return false
	}
	base := filepath.Base(path)
	return (strings.HasPrefix(base, "ld-") || strings.HasPrefix(base, "ld64.so")) && strings.Contains(base, ".so")
}
