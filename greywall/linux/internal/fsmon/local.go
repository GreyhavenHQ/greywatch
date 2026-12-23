package fsmon

import (
	"sort"
	"sync"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The local layer in fs monitoring, as the macOS
// ES client (esfcore local_darwin.go). A process whose user has a local
// layer is tracked when a local profile owns it (the default profile owns
// every process). Its events are reported for the user (frame.Local, with
// the owner uid) when the layer's scope matches. Local fs rules are
// reported as outcomes: notifications come after the fact, so a rule in
// Block that did not stop the operation is deny_unenforceable here (the
// BPF LSM program refuses operations, localfs_linux.go).

// LocalLayers returns a uid's compiled local layer, or nil (out of scope).
type LocalLayers func(uid uint32) *profile.Layer

type localSource struct {
	fn         LocalLayers
	wantsReads func() bool
}

// SetLocalLayers installs the per-uid layer source. wantsReads reports
// whether any user's layer reports read-only opens; call
// UpdateSubscriptions when it may have changed. Running processes are
// re-evaluated by the next tree seed (Start, or LocalLayersChanged).
func (m *Monitor) SetLocalLayers(fn LocalLayers, wantsReads func() bool) {
	m.local.Store(&localSource{fn: fn, wantsReads: wantsReads})
	m.UpdateSubscriptions()
}

// SetLocalUIDs installs the source of the uids that have a local layer
// (on Linux): their sensitive paths are selected for the
// sensitive-read source. Call LocalLayersChanged when the set changes.
func (m *Monitor) SetLocalUIDs(fn func() []uint32) { m.localUIDs.Store(&fn) }

// wantsOpen reports whether fanotify open events are needed (as the macOS ES client): a local profile reports reads. A written file is
// reported once, at close-write, so modify events are never needed.
func (m *Monitor) wantsOpen() bool {
	s := m.local.Load()
	return s != nil && s.fn != nil && s.wantsReads != nil && s.wantsReads()
}

func (m *Monitor) localLayer(uid uint32) *profile.Layer {
	s := m.local.Load()
	if s == nil || s.fn == nil {
		return nil
	}
	return s.fn(uid)
}

// SetExecHook is told of each process exec
// the eBPF or proc-connector source reports, after the monitor evaluated
// it; start is the process's start time (0: not reported). It runs on the
// process event loop: /proc reads only. Call before Start.
func (m *Monitor) SetExecHook(fn func(pid int32, start uint64)) { m.execHook = fn }

// SetForkHook is told of each new process
// the eBPF source reports, with its parent's start time and its effective
// uid. It runs on the process event loop: no reads. Call before Start.
func (m *Monitor) SetForkHook(fn func(pid int32, start uint64, ppid int32, parentStart uint64, uid uint32)) {
	m.forkHook = fn
}

// SetExitHook is told of each process exit:
// from eBPF with the start time and the exit's CLOCK_BOOTTIME ns, from the
// proc connector with both 0 (the exit is now). It runs on the process
// event loop: no reads. Call before Start.
func (m *Monitor) SetExitHook(fn func(pid int32, start, atBootNS uint64)) { m.exitHook = fn }

// hasLocal reports whether a layer source is installed.
func (m *Monitor) hasLocal() bool {
	s := m.local.Load()
	return s != nil && s.fn != nil
}

// localProfileFor is the local profile that owns identity id for uid, or "".
func (m *Monitor) localProfileFor(uid uint32, id engine.Identity) string {
	if l := m.localLayer(uid); l != nil {
		return l.ProfileID(id)
	}
	return ""
}

// withLocal records an exec of image self in a tree entry: self is the process's own identity; the local profile is
// the one a user profile that owns the image gives, else the one the entry
// inherited (per-app rules and scope reach the children), else the default
// profile (Layer.ChildProfile). Without a layer (nothing is reported
// locally) the profile stays.
func withLocal(l *profile.Layer, pi procInfo, self engine.Identity) procInfo {
	pi.self = self
	if l != nil {
		pi.local, pi.localID = l.ChildProfile(pi.local, pi.localID, self)
	}
	return pi
}

// localFsRule is the local fs rule outcome for a process of profile lp
// whose own identity is self, by both chains (the profile's and all
// programs'); both sides of a rename count (a deny on either
// side wins, else the stronger).
func localFsRule(l *profile.Layer, lp string, self engine.Identity, path, targetPath, op, access string) profile.FsRuleDecision {
	none := profile.FsRuleDecision{Result: engine.ResultObserve, RuleIndex: -1}
	if l == nil || lp == "" {
		return none
	}
	// FAN_OPEN does not say read or write: never invent a rule outcome.
	if op == "open" && access == "" {
		return none
	}
	pick := func(d, t profile.FsRuleDecision) profile.FsRuleDecision {
		if t.Block && !d.Block || strongerFsResult(d.Result, t.Result) != d.Result {
			t.Block = t.Block || d.Block
			return t
		}
		return d
	}
	d := l.FsOpFor(lp, self, path, op, access)
	if targetPath != "" {
		d = pick(d, l.FsOpFor(lp, self, targetPath, op, access))
	}
	// A hard link also counts as a read of its source (as
	// macOS): the new name gives the same data. Only the BPF LSM reports
	// "link" with its source; fanotify reports the new name as a create.
	if op == "link" {
		d = pick(d, l.FsClassFor(lp, self, path, "read"))
	}
	// No kernel enforcement for the all-programs chain on Linux yet: its
	// Block runs as Watch.
	if d.Chain == profile.ChainAll && d.Result == engine.ResultDeny {
		d.Block, d.Result = false, engine.ResultWouldDeny
	}
	return d
}

// localTag decides a tracked process's fs event for its user's layer: the
// tag to put on the frame, or nil when the layer does not report it.
func (m *Monitor) localTag(pi procInfo, path, targetPath, op, access string) *endpointwire.LocalTag {
	l := m.localLayer(pi.uid)
	if l == nil || pi.local == "" {
		return nil
	}
	lp, owner := pi.local, pi.localID
	// The local scope is the profile's: of the identity that owns it.
	ld := l.Fs(owner, path, op, access)
	if !ld.Matched && targetPath != "" {
		ld = l.Fs(owner, targetPath, op, access)
	}
	sensitive := l.IsSensitive(path) || (targetPath != "" && l.IsSensitive(targetPath))
	if sensitive && !ld.Matched {
		ld = profile.FsDecision{Matched: true, ProfileID: lp}
	}
	self := pi.self
	if self == (engine.Identity{}) {
		self = pi.identity
	}
	lr := localFsRule(l, lp, self, path, targetPath, op, access)
	// One row per Watch match: the kernel's local file rules report it too
	// (emitKernelLocal); the first of the two gives the row.
	if lr.Result == engine.ResultWouldDeny && !m.rt.localClaim(pi.start, engine.FsOpClass(op, access), path) {
		return nil
	}
	if lr.Result == engine.ResultDeny {
		lr.Result = engine.ResultDenyUnenforceable // after the fact
	}
	// A local rule outcome is reported even outside the local scope.
	if lr.Result != engine.ResultObserve && !ld.Matched {
		ld = profile.FsDecision{Matched: true, ProfileID: lp}
	}
	if !ld.Matched {
		return nil
	}
	t := profile.Tag(ld.ProfileID, pi.identity)
	t.UID = pi.uid
	t.Sensitive = sensitive
	if r := lr.Result; profile.Decided(r) {
		t.Result, t.Rule = r, lr.Ref(lp)
	}
	return t
}

// seedRow is one process of a tree seed.
type seedRow struct {
	pid, ppid int32
	start     uint64
	uid       uint32
	id        engine.Identity
}

// parentFirst orders the rows so a process comes after its parent (when
// the parent is a row too); a parent-pid loop is cut.
func parentFirst(rows []seedRow) []seedRow {
	byPID := make(map[int32]int, len(rows))
	for i, r := range rows {
		byPID[r.pid] = i
	}
	depth := make([]int, len(rows))
	for i := range depth {
		depth[i] = -1
	}
	var walk func(i, n int) int
	walk = func(i, n int) int {
		if depth[i] >= 0 {
			return depth[i]
		}
		d := 0
		if j, ok := byPID[rows[i].ppid]; ok && j != i && n < 64 {
			d = walk(j, n+1) + 1
		}
		depth[i] = d
		return d
	}
	idx := make([]int, len(rows))
	for i := range rows {
		walk(i, 0)
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return depth[idx[a]] < depth[idx[b]] })
	out := make([]seedRow, len(rows))
	for k, i := range idx {
		out[k] = rows[i]
	}
	return out
}

// seedInherit gives each running process whose parent (same user, same
// incarnation) has a user profile what a fork and exec under that parent
// would have: the parent's profile while it owns the image
// or the identity it came from (Layer.ChildProfile). A process the
// default profile (or none) tracked moves; one not tracked is tracked as
// the parent's child (as inheritParent). A process never moves to the
// default profile here. The seed decides each process without this: a
// child that ran under the default profile when its parent's profile was
// added kept the default profile.
func (m *Monitor) seedInherit(rows []seedRow) {
	if !m.hasLocal() || len(rows) == 0 {
		return
	}
	starts := make(map[int32]uint64, len(rows))
	layers := map[uint32]*profile.Layer{}
	for _, r := range rows {
		starts[r.pid] = r.start
		if _, ok := layers[r.uid]; !ok {
			layers[r.uid] = m.localLayer(r.uid)
		}
	}
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	for _, r := range parentFirst(rows) {
		ps, ok := starts[r.ppid]
		l := layers[r.uid]
		if !ok || r.ppid == r.pid || l == nil {
			continue
		}
		p, ok := m.tree[r.ppid]
		if !ok || p.start != ps || p.exitedAt != 0 || p.uid != r.uid || p.local == "" || p.local == profile.DefaultID {
			continue
		}
		e, ok := m.tree[r.pid]
		if ok && e.start == r.start && e.exitedAt != 0 {
			continue // exited since the walk
		}
		if ok && e.start > r.start {
			// The pid is another, newer process now (its entry
			// came from a live event): the row's process is gone.
			continue
		}
		if ok && e.start == r.start {
			self := e.self
			if self == (engine.Identity{}) {
				self = e.identity
			}
			lp, owner := l.ChildProfile(p.local, p.localID, self)
			if lp == e.local || lp == "" || lp == profile.DefaultID {
				continue
			}
			e.local, e.localID = lp, owner
		} else {
			// Not tracked, or an entry of an older process with this pid.
			e = p
			e.start, e.uid, e.exitedAt = r.start, r.uid, 0
			e = withLocal(l, e, r.id)
		}
		m.tree[r.pid] = e
		m.noteLocalProc(r.pid)
	}
}

// seedQueue coalesces tree seeds: each layer change asked for a
// full /proc walk, and the walks queued one behind the other on the seed
// lock. Now at most one walk waits; it clears the flag once it holds the
// lock and before it reads the layers, so a change after that asks for
// one more walk, and a change before it is in this one.
type seedQueue struct{ pending atomic.Bool }

// kick runs walk under lock in a new goroutine, unless a walk is waiting
// already. It reports whether it started one.
func (q *seedQueue) kick(lock sync.Locker, walk func()) bool {
	if q.pending.Swap(true) {
		return false
	}
	go func() {
		lock.Lock()
		defer lock.Unlock()
		q.pending.Store(false)
		walk()
	}()
	return true
}
