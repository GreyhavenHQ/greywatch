// Package fsmon is the Linux filesystem monitor — the port of the macOS
// Endpoint Security core (darwin/esfcore). It tracks the processes of the
// users that have a local layer (seeded on exec, inherited on fork, dropped
// on exit), each with the local profile that owns it, captures filesystem
// operations with fanotify, scopes them to tracked pids and the profile's
// paths, coalesces repeats, and hands seq-less fs frames to the sink. A BPF
// LSM program refuses what a local file rule in Block covers, on supported
// kernels (localfs_linux.go); notification capture is asynchronous.
//
// This file is the cgo-free, OS-free core (tree, filter, coalesce, stats) so
// the rules that decide what leaves the device are unit-testable anywhere;
// the kernel plumbing lives in *_linux.go.
package fsmon

import (
	"encoding/json"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// Sink receives seq-less fs frames. Must be cheap and non-blocking.
type Sink interface {
	FsEvent(endpointwire.FsEventFrame)
}

// NopSink discards frames.
type NopSink struct{}

func (NopSink) FsEvent(endpointwire.FsEventFrame) {}

// coalesceWindowMs collapses repeated identical accesses — the same process
// doing the same op on the same path — to at most one frame per window. This
// is the primary read-volume control. coalesceMax bounds the dedup map; on
// overflow it is cleared wholesale.
const (
	coalesceWindowMs = 5000
	coalesceMax      = 1 << 16
)

// procInfo is what we remember about a tracked process.
type procInfo struct {
	identity engine.Identity
	start    uint64 // starttime, the pidversion analogue
	uid      uint32 // effective uid: picks that user's local layer
	// exitedAt is non-zero once the process exited. The entry is kept as a
	// tombstone for exitGrace so file events that arrive after the exit
	// notification (the two kernel streams are not ordered relative to each
	// other) still attribute; a janitor prunes it afterwards.
	exitedAt        int64  // unix ms
	birthNS, exitNS uint64 // kernel event times, for queued lifecycle events
	// local is the local profile that owns the process. self is the process's own image identity (identity is the
	// tree root's, kept by descendants); localID
	// is the identity that owns local (the ancestor's, for a child that
	// kept its parent's profile). File rules match except on self; the local scope is localID's profile.
	local   string
	self    engine.Identity
	localID engine.Identity
	// checkedStart/checkedAt: /proc confirmed start time checkedStart at
	// checkedAt (unix ms; trackedCurrent). An entry
	// copied to another process (fork, inherit) has another start, so it
	// is checked again.
	checkedStart uint64
	checkedAt    int64
}

// exitGrace is how long an exited process stays attributable.
const exitGrace = 2000 // ms

// Monitor is the fs capture state.
type Monitor struct {
	sink  Sink
	ident *proc.Resolver

	treeMu sync.Mutex
	tree   map[int32]procInfo

	dedupMu sync.Mutex
	dedup   map[string]int64 // "pid|op|access|path" -> last emit ms

	homeMu     sync.Mutex
	homeByUID  map[uint32]string
	lookupHome func(uid uint32) string

	selfPID int32
	phase   atomic.Pointer[Phase]
	startMu sync.Mutex // serializes Start

	// Notification counters (see Stats).
	statSeen, statUntracked, statFiltered, statCoalesced, statEmitted atomic.Uint64
	statOverflow                                                      atomic.Uint64
	// The per-uid local layer source. local.go.
	local atomic.Pointer[localSource]
	// subMu serializes UpdateSubscriptions.
	subMu sync.Mutex
	// Losses for the capture audit log.
	statBPFLost, statLateDropped atomic.Uint64
	// Told of each process exec (SetExecHook).
	execHook func(pid int32, start uint64)
	// Told of each fork and process exit
	// (SetForkHook, SetExitHook).
	forkHook func(pid int32, start uint64, ppid int32, parentStart uint64, uid uint32)
	exitHook func(pid int32, start, atBootNS uint64)
	// The uids with a local
	// layer (SetLocalUIDs), for the sensitive-read selection; sensOn while
	// the sensitive-read source runs (it then owns sensitive opens).
	localUIDs atomic.Pointer[func() []uint32]
	sensOn    atomic.Bool

	// Linux runtime (monitor_linux.go).
	rt runtime
}

// Phase is the monitor's health.
type Phase struct {
	State  string `json:"state"` // starting | active | disabled | failed | stopped
	Reason string `json:"reason,omitempty"`
}

// New returns a Monitor. ident resolves exec'd images; sink receives frames.
func New(sink Sink, ident *proc.Resolver) *Monitor {
	if sink == nil {
		sink = NopSink{}
	}
	m := &Monitor{
		sink:       sink,
		ident:      ident,
		tree:       map[int32]procInfo{},
		dedup:      make(map[string]int64, 1024),
		homeByUID:  map[uint32]string{},
		lookupHome: defaultHome,
	}
	m.setPhase(Phase{State: "starting"})
	return m
}

// Disable records an intentionally disabled monitor. Call before Start.
func (m *Monitor) Disable() { m.setPhase(Phase{State: "disabled"}) }

func (m *Monitor) setPhase(p Phase) { m.phase.Store(&p) }

// Status returns the current phase.
func (m *Monitor) Status() Phase {
	if p := m.phase.Load(); p != nil {
		return *p
	}
	return Phase{State: "starting"}
}

// OnExec re-evaluates a process after it execs a new image: an image a
// profile of its user's local layer owns is tracked with that profile (the
// default profile owns every image); an image no profile owns keeps the
// profile of its parent, provided its process starttime still matches. A
// process of a user without a layer is not tracked.
func (m *Monitor) OnExec(pid int32, id engine.Identity, start uint64, uid uint32) {
	l := m.localLayer(uid)
	lp := ""
	if l != nil {
		lp = l.ProfileID(id)
	}
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	prior, live := m.tree[pid]
	live = live && prior.start == start && prior.exitedAt == 0
	switch {
	case live && l == nil && prior.uid != uid:
		// A tracked process that now runs as a user without a layer (sudo
		// to root) leaves the tree; with a layer it keeps its profile under
		// the new uid.
		delete(m.tree, pid)
	case live:
		// The process's own image; the local
		// layer decides on the new image itself, and an image no user
		// profile owns stays with its parent's profile.
		prior.uid = uid
		m.tree[pid] = withLocal(l, prior, id)
	case lp != "":
		m.tree[pid] = withLocal(l, procInfo{identity: id, start: start, uid: uid}, id)
	default:
		delete(m.tree, pid)
	}
	m.noteLocalProc(pid)
}

// LocalEnforcing reports whether the kernel enforces the local file rules
// ("Linux enforcement"): Block blocks.
func (m *Monitor) LocalEnforcing() bool { return m.rt.localEnforcing() }

// noteLocalProc passes a process's tree entry to the kernel's local file
// rules (its profile). Called with treeMu held.
func (m *Monitor) noteLocalProc(pid int32) {
	if pi, ok := m.tree[pid]; ok && pi.exitedAt == 0 {
		m.rt.localProc(pid, pi)
	}
}

// emitKernelLocal reports a decision of the kernel's local file rules: a
// Block refusal (result deny) or a Watch match (would_deny). The open did
// not happen (Block) or is reported here only (Watch, see localTag), so
// this is the operation's row. The row names the program's own image.
func (m *Monitor) emitKernelLocal(pid int32, start uint64, uid uint32, path, target, op, access string, isDir bool, result, ref string) {
	m.statSeen.Add(1)
	m.treeMu.Lock()
	pi, ok := m.tree[pid]
	m.treeMu.Unlock()
	if !ok || pi.start != start {
		pi = procInfo{uid: uid, start: start}
	}
	lp := pi.local
	if lp == "" {
		lp = profile.DefaultID
	}
	t := profile.Tag(lp, pi.identity)
	if pi.self != (engine.Identity{}) {
		own := profile.Tag("", pi.self)
		t.Exe, t.ExePath = own.Exe, own.ExePath
	}
	t.UID = uid
	if l := m.localLayer(uid); l != nil {
		t.Sensitive = l.IsSensitive(path) || (target != "" && l.IsSensitive(target))
	}
	t.Result, t.Rule = result, ref
	now := time.Now().UnixMilli()
	if !m.coalesce(pid, op, access+"|kernel|"+result+"|"+target, path, now) {
		m.statCoalesced.Add(1)
		return
	}
	m.statEmitted.Add(1)
	m.sink.FsEvent(endpointwire.FsEventFrame{
		Local:     t,
		TS:        now,
		Kind:      endpointwire.FsEventKind,
		SessionID: proc.SessionID(int(pid), start),
		Payload: endpointwire.FsEventPayload{
			Path: path, Op: op, Access: access, TargetPath: target, IsDir: isDir, Result: engine.ResultObserve,
		},
	})
}

// OnFork adds a forked child, inheriting the parent's profile and identity. The
// child carries its OWN start time and uid (a setuid child resolves "~"
// against the user it actually runs as).
func (m *Monitor) OnFork(pid, ppid int32, start uint64, uid uint32) {
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	if p, ok := m.tree[ppid]; ok && p.exitedAt == 0 {
		p.start = start
		p.uid = uid
		m.tree[pid] = p
	} else {
		delete(m.tree, pid)
	}
}

// OnExit marks a pid exited; it stays attributable for exitGrace, then
// PruneExited drops it.
func (m *Monitor) OnExit(pid int32) {
	m.onExitAt(pid, nowMillis())
}

func (m *Monitor) onExitAt(pid int32, tsMs int64) {
	m.treeMu.Lock()
	if pi, ok := m.tree[pid]; ok && pi.exitedAt == 0 {
		pi.exitedAt = tsMs
		m.tree[pid] = pi
	}
	m.treeMu.Unlock()
}

// PruneExited drops tombstones older than exitGrace.
func (m *Monitor) PruneExited() {
	m.pruneExitedAt(nowMillis())
}

func (m *Monitor) pruneExitedAt(tsMs int64) {
	m.treeMu.Lock()
	for pid, pi := range m.tree {
		if pi.exitedAt != 0 && tsMs-pi.exitedAt > exitGrace {
			delete(m.tree, pid)
		}
	}
	m.treeMu.Unlock()
}

// Live reports whether pid is tracked and has not exited (a re-exec of a
// tombstoned pid number is a new process and must be evaluated afresh).
func (m *Monitor) Live(pid int32) bool {
	m.treeMu.Lock()
	pi, ok := m.tree[pid]
	m.treeMu.Unlock()
	return ok && pi.exitedAt == 0
}

func nowMillis() int64 { return time.Now().UnixMilli() }

// Tracked reports whether pid belongs to a monitored tree — the cheap check
// the capture loop makes BEFORE resolving an event's path.
func (m *Monitor) Tracked(pid int32) bool {
	m.treeMu.Lock()
	_, ok := m.tree[pid]
	m.treeMu.Unlock()
	return ok
}

// TrackedCount returns the tree size.
func (m *Monitor) TrackedCount() int {
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	return len(m.tree)
}

// OnFsEvent is the hot path: drop unless pid is tracked and its user's layer
// reports the event, then coalesce and emit a seq-less frame.
func (m *Monitor) OnFsEvent(pid int32, op, path, targetPath, access string, isDir bool, tsMillis int64) {
	m.onFsEvent(pid, op, path, targetPath, access, isDir, tsMillis, false)
}

// onFsEvent is OnFsEvent; sensRead marks a sensitive read of the eBPF
// source.
func (m *Monitor) onFsEvent(pid int32, op, path, targetPath, access string, isDir bool, tsMillis int64, sensRead bool) {
	m.statSeen.Add(1)
	m.treeMu.Lock()
	pi, tracked := m.tree[pid]
	m.treeMu.Unlock()
	if !tracked || pi.local == "" {
		m.statUntracked.Add(1)
		return
	}
	local := m.localTag(pi, path, targetPath, op, access)
	// The sensitive-read source owns sensitive opens (it knows the access,
	// so the rules' outcome): fanotify's open of one is not reported.
	if local != nil && local.Sensitive && op == "open" && access == "" && m.sensOn.Load() {
		local = nil
	}
	if local == nil {
		m.statFiltered.Add(1)
		return
	}
	// A sensitive read names the program that read (its own image, as the
	// macOS sensitive-read client does), not its tree's root.
	if sensRead && pi.self != (engine.Identity{}) {
		own := profile.Tag("", pi.self)
		local.Exe, local.ExePath = own.Exe, own.ExePath
	}
	if !m.coalesce(pid, op, access+"|"+local.Result+"|"+targetPath, path, tsMillis) {
		m.statCoalesced.Add(1)
		return
	}
	m.statEmitted.Add(1)
	m.sink.FsEvent(endpointwire.FsEventFrame{
		Local:     local,
		TS:        tsMillis,
		Kind:      endpointwire.FsEventKind,
		SessionID: proc.SessionID(int(pid), pi.start),
		Payload: endpointwire.FsEventPayload{
			Path:       path,
			Op:         op,
			Access:     access,
			TargetPath: targetPath,
			IsDir:      isDir,
			Result:     engine.ResultObserve,
		},
	})
}

// coalesce reports whether this access should be emitted (true) or dropped as
// a recent duplicate (false).
func (m *Monitor) coalesce(pid int32, op, access, path string, tsMs int64) bool {
	key := strconv.Itoa(int(pid)) + "|" + op + "|" + access + "|" + path
	m.dedupMu.Lock()
	defer m.dedupMu.Unlock()
	if last, ok := m.dedup[key]; ok && tsMs-last < coalesceWindowMs && tsMs >= last {
		return false
	}
	if len(m.dedup) >= coalesceMax {
		m.dedup = make(map[string]int64, 1024)
	}
	m.dedup[key] = tsMs
	return true
}

// Stats is the capture counter snapshot (same shape as gwfs_stats on macOS).
type Stats struct {
	Overflow  uint64 `json:"overflow"`
	Seen      uint64 `json:"seen"`
	Untracked uint64 `json:"untracked"`
	Filtered  uint64 `json:"filtered"`
	Coalesced uint64 `json:"coalesced"`
	Emitted   uint64 `json:"emitted"`
	Tracked   int    `json:"tracked_pids"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`

	// eBPF process events the kernel lost, and
	// events of exited processes dropped because the late queue was full.
	BPFLost     uint64 `json:"bpf_lost,omitempty"`
	LateDropped uint64 `json:"late_dropped,omitempty"`
	// The sensitive-read source
	// ("fexit", "kprobe", or why it is off), reads under a selected path
	// too deep to name, and reads whose path did not check out.
	SensReads      string `json:"sens_reads,omitempty"`
	SensDeep       uint64 `json:"sens_deep,omitempty"`
	SensUnverified uint64 `json:"sens_unverified,omitempty"`
	// Local file rule enforcement
	// in the kernel (localfs_linux.go); nil where it is not built.
	LocalEnforce *LocalEnforceStats `json:"local_enforce,omitempty"`
}

// LocalEnforceStats is the local file rule program's state: "bpf_lsm",
// "partial" (a user's rules could not be installed: Reason) or "off"
// (Reason); its counters since start.
type LocalEnforceStats struct {
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	Users       int    `json:"users,omitempty"`
	Refused     uint64 `json:"refused,omitempty"`
	Watched     uint64 `json:"watched,omitempty"`
	Unresolved  uint64 `json:"unresolved,omitempty"`
	Lost        uint64 `json:"lost,omitempty"`
	Busy        uint64 `json:"busy,omitempty"`
	Deep        uint64 `json:"deep,omitempty"`
	Truncated   uint64 `json:"truncated,omitempty"`
	ProcDropped uint64 `json:"proc_dropped,omitempty"`
}

// Stats returns the counters.
func (m *Monitor) Stats() Stats {
	p := m.Status()
	st := Stats{
		Overflow: m.statOverflow.Load(),
		Seen:     m.statSeen.Load(), Untracked: m.statUntracked.Load(), Filtered: m.statFiltered.Load(),
		Coalesced: m.statCoalesced.Load(), Emitted: m.statEmitted.Load(), Tracked: m.TrackedCount(),
		BPFLost: m.statBPFLost.Load(), LateDropped: m.statLateDropped.Load(),
		State: p.State, Reason: p.Reason,
	}
	st.SensReads, st.SensDeep, st.SensUnverified = m.rt.sensStatus()
	st.LocalEnforce = m.rt.localStatus()
	return st
}

// StatsJSON renders Stats.
func (m *Monitor) StatsJSON() []byte {
	b, _ := json.Marshal(m.Stats())
	return b
}

// forkRecorded retains lineage even when procfs has already lost a short-lived
// intermediate process. Unknown incarnations seed queued lifecycle events only;
// the Linux event boundary validates a real incarnation before file attribution.
func (m *Monitor) forkRecorded(pid, ppid int32, start, parentStart uint64, uid uint32, at uint64) {
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	p, ok := m.tree[ppid]
	if !ok || (parentStart != 0 && p.start != parentStart) ||
		(p.birthNS != 0 && at < p.birthNS) ||
		(p.exitedAt != 0 && (p.exitNS == 0 || at > p.exitNS)) {
		return
	}
	p.start, p.uid, p.birthNS, p.exitNS, p.exitedAt = start, uid, at, 0, 0
	if start == 0 {
		p.exitedAt = nowMillis()
		p.exitNS = ^uint64(0)
	}
	m.tree[pid] = p
}

func (m *Monitor) exitRecorded(pid int32, start, at uint64) {
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	p, ok := m.tree[pid]
	if !ok || (start != 0 && p.start != start) {
		return
	}
	p.exitedAt, p.exitNS = nowMillis(), at
	m.tree[pid] = p
}
