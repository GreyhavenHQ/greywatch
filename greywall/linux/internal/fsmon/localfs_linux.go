//go:build linux

package fsmon

// The local file rules enforced
// by the BPF LSM program bpf/localfs.bpf.c. The daemon compiles each
// user's chains (localfs_compile.go) into the program's maps, writes each
// process's local profile into its task storage (the kernel copies it to
// children at fork), and turns the program's records (Block refusals,
// Watch matches) into rows.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/bpfutil"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

const (
	localRefreshGap = 30 * time.Second
	localProcQueue  = 4096
	localEventQueue = 1024
	// localImageWait bounds how long a record waits for its reader's image
	// (as sensImageWait).
	localImageWait = 2 * time.Second
)

// localUser is one user's installed policy.
type localUser struct {
	layer        *profile.Layer // the layer the policy was compiled from
	policy       *localPolicy
	pre          localPrefilter
	profileNums  map[string]uint32 // profile id → number (stable while running)
	profileNames map[uint32]string
	automata     []uint32
	decisions    []localfsDecisionKey
	profileKeys  []localfsProfileKey
	anchors      map[localfsAnchorKey]localfsAnchor
	names        map[localfsNameKey]uint32
	rec          localfsUser // the user record without its prefilter
}

// localProcWrite asks for a process's profile to be written.
type localProcWrite struct {
	pid int32
	pi  procInfo
}

type localEnforcer struct {
	objs   localfsObjects
	links  []link.Link
	reader *ringbuf.Reader
	done   chan struct{}
	quit   chan struct{}
	stop   sync.Once
	kick   chan struct{}
	procs  chan localProcWrite

	mu      sync.Mutex
	nextID  uint32
	users   map[uint32]*localUser
	retired []func() // removals of the previous install, done at the next one
	want    atomic.Pointer[[]string]
	// claimed: the Watch reads reported lately (process start and path →
	// unix ms), by the kernel record or the captured event, whichever came
	// first: the other gives no second row.
	claimedMu sync.Mutex
	claimed   map[string]int64
	// changed: an install changed a policy since the last full write of
	// the process profiles.
	changed bool

	installErr atomic.Pointer[string]
	inos       inoCache
	queueLost  atomic.Uint64 // records dropped (userspace queue full)
	truncated  atomic.Uint64
	dropped    atomic.Uint64 // process writes dropped (queue full)
	running    bool
}

// openLocalEnforcer loads and attaches the program. It needs the BPF LSM
// and the kfuncs of Linux 6.12+ (bpf_path_d_path, bpf_get_task_exe_file).
func openLocalEnforcer() (*localEnforcer, error) {
	lsms, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil || !slices.Contains(strings.Split(strings.TrimSpace(string(lsms)), ","), "bpf") {
		return nil, errors.New("BPF LSM is not enabled (lsm= needs bpf)")
	}
	if err := bpfutil.Prepare(); err != nil {
		return nil, err
	}
	e := &localEnforcer{
		done: make(chan struct{}), quit: make(chan struct{}), kick: make(chan struct{}, 1),
		procs: make(chan localProcWrite, localProcQueue), users: map[uint32]*localUser{}, nextID: 1,
	}
	if err := loadLocalfsObjects(&e.objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			logx.Logf(logx.FS, "local file rules: verifier: %+v", verr)
		}
		return nil, fmt.Errorf("load local file rule program (Linux 6.12+ kfuncs): %w", err)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/1/ns/mnt", &ns); err != nil {
		e.close()
		return nil, err
	}
	cfg := localfsConfig{Self: uint32(os.Getpid()), MntNs: uint32(ns.Ino)} //nolint:gosec // pid and nsfs inode fit
	if err := e.objs.Settings.Put(uint32(0), cfg); err != nil {
		e.close()
		return nil, err
	}
	// Inheritance first, then the checks.
	o := &e.objs.localfsPrograms
	for _, p := range []*ebpf.Program{
		o.LocalTaskAlloc, o.LocalExec, o.LocalOpen, o.LocalTruncate, o.LocalFileTruncate, o.LocalMknod, o.LocalMkdir,
		o.LocalSymlink, o.LocalUnlink, o.LocalRmdir, o.LocalRename, o.LocalLink, o.LocalChmod, o.LocalChown,
	} {
		l, err := link.AttachLSM(link.LSMOptions{Program: p})
		if err != nil {
			e.close()
			return nil, fmt.Errorf("attach local file rule program: %w", err)
		}
		e.links = append(e.links, l)
	}
	if e.reader, err = ringbuf.NewReader(e.objs.Events); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *localEnforcer) close() {
	e.stop.Do(func() { close(e.quit) })
	for _, l := range e.links {
		_ = l.Close()
	}
	if e.reader != nil {
		_ = e.reader.Close()
	}
	if e.running {
		<-e.done
	}
	_ = e.objs.Close()
}

// run installs the policies, then keeps them and the process profiles
// current and reads the records until stop.
func (e *localEnforcer) run(m *Monitor, stop <-chan struct{}) {
	defer close(e.done)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); e.readLoop(m) }()
	go func() { defer wg.Done(); e.procLoop(m, stop) }()
	t := time.NewTicker(localRefreshGap)
	defer t.Stop()
	e.refresh(m)
	for {
		select {
		case <-stop:
		case <-e.quit:
		case <-t.C:
			e.refresh(m)
			continue
		case <-e.kick:
			e.refresh(m)
			continue
		}
		break
	}
	e.stop.Do(func() { close(e.quit) })
	if e.reader != nil {
		_ = e.reader.Close()
	}
	wg.Wait()
}

func (e *localEnforcer) requestRefresh() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// wants reports whether a create or rename at p may change a prefilter.
func (e *localEnforcer) wants(p string) bool {
	w := e.want.Load()
	if w == nil || p == "" {
		return false
	}
	for _, s := range *w {
		if s == p || strings.HasPrefix(s, p+"/") {
			return true
		}
	}
	return false
}

// localClaimWindow is how long a reported Watch read stays claimed.
const localClaimWindow = 5000 // ms

// claim reports whether the Watch match of class (an fsClasses index) on
// path by the process started at start is not reported yet, and claims
// it: the kernel record and the captured event (fanotify, the
// sensitive-read source) of one operation come in either order; the first
// one gives the row.
func (e *localEnforcer) claim(start uint64, class int, path string) bool {
	now := time.Now().UnixMilli()
	k := fmt.Sprintf("%d|%d|%s", start, class, path)
	e.claimedMu.Lock()
	defer e.claimedMu.Unlock()
	if t, ok := e.claimed[k]; ok && now-t < localClaimWindow {
		return false
	}
	if e.claimed == nil || len(e.claimed) >= 4096 {
		e.claimed = map[string]int64{}
	}
	e.claimed[k] = now
	return true
}

// --- policies ----------------------------------------------------------------

// localCompiled is a user's layer compiled outside e.mu (a large chain
// takes a second or more; process profile writes must not wait for it).
type localCompiled struct {
	layer  *profile.Layer
	policy *localPolicy
	err    error
}

func (e *localEnforcer) refresh(m *Monitor) {
	var uids []uint32
	if fn := m.localUIDs.Load(); fn != nil && *fn != nil {
		uids = (*fn)()
	}
	layers := map[uint32]*profile.Layer{}
	for _, uid := range uids {
		if l := m.localLayer(uid); l != nil {
			layers[uid] = l
		}
	}
	e.mu.Lock()
	compiled := map[uint32]localCompiled{}
	for uid, l := range layers {
		if u := e.users[uid]; u == nil || u.layer != l {
			compiled[uid] = localCompiled{layer: l}
		}
	}
	e.mu.Unlock()
	for uid, c := range compiled {
		profiles, all := c.layer.KernelChains()
		if len(profiles) != 0 || all != nil {
			c.policy, c.err = compileLocalPolicy(profiles, all)
			compiled[uid] = c
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.retired {
		r()
	}
	e.retired = nil
	seen := map[uint32]bool{}
	var want []string
	var errs []string
	for _, uid := range uids {
		l := layers[uid]
		if l == nil {
			continue
		}
		seen[uid] = true
		c, ok := compiled[uid]
		if !ok || c.layer != l {
			c = localCompiled{layer: l}
		}
		if err := e.install(m, uid, l, c); err != nil {
			errs = append(errs, fmt.Sprintf("uid %d: %v", uid, err))
			logx.Logf(logx.FS, "local file rules: uid %d: %v", uid, err)
			continue
		}
		if u := e.users[uid]; u != nil {
			want = append(want, u.pre.want...)
		}
	}
	for uid := range e.users {
		if !seen[uid] {
			e.remove(uid)
			e.changed = true
		}
	}
	sorted := slices.Compact(slices.Sorted(slices.Values(want)))
	e.want.Store(&sorted)
	if len(errs) == 0 {
		e.installErr.Store(nil)
	} else {
		msg := strings.Join(errs, "; ")
		e.installErr.Store(&msg)
	}
	// Every running process of these users gets its profile when a policy
	// changed (a layer change can move processes; a new install has none
	// yet); execs keep them current otherwise.
	if !e.changed {
		return
	}
	e.changed = false
	m.treeMu.Lock()
	writes := make([]localProcWrite, 0, len(m.tree))
	for pid, pi := range m.tree {
		if pi.exitedAt == 0 && e.users[pi.uid] != nil {
			writes = append(writes, localProcWrite{pid, pi})
		}
	}
	m.treeMu.Unlock()
	for _, w := range writes {
		e.writeProc(w.pid, w.pi)
	}
}

// install installs uid's layer (compiled in c when it changed) and its
// prefilter, and writes what differs into the maps. Called with e.mu held.
func (e *localEnforcer) install(m *Monitor, uid uint32, l *profile.Layer, c localCompiled) error {
	old := e.users[uid]
	profiles, all := l.KernelChains()
	if len(profiles) == 0 && all == nil {
		if old != nil {
			e.remove(uid)
		}
		return nil
	}
	u := &localUser{layer: l, profileNums: map[string]uint32{}, profileNames: map[uint32]string{}}
	if old != nil && old.layer == l {
		u.policy, u.automata, u.decisions, u.profileKeys = old.policy, old.automata, old.decisions, old.profileKeys
		u.profileNums, u.profileNames, u.rec = old.profileNums, old.profileNames, old.rec
	} else {
		if c.err != nil {
			return c.err
		}
		p := c.policy
		if p == nil || c.layer != l {
			// Not compiled outside the lock (a layer that changed since).
			var err error
			if p, err = compileLocalPolicy(profiles, all); err != nil {
				return err
			}
		}
		u.policy = p
		var n uint64
		if p.all != nil {
			n += uint64(p.all.truncated)
		}
		for _, c := range p.profiles {
			n += uint64(c.truncated)
		}
		if n != 0 {
			e.truncated.Add(n)
			logx.Logf(logx.FS, "local file rules: uid %d: %d decision lists cut at %d entries", uid, n, localDecisionMax)
		}
		// Profile numbers stay with their profiles across installs.
		next := uint32(1)
		if old != nil {
			for id, num := range old.profileNums {
				if _, ok := profiles[id]; ok {
					u.profileNums[id], u.profileNames[num] = num, id
					next = max(next, num+1)
				}
			}
		}
		for id := range profiles {
			if _, ok := u.profileNums[id]; !ok {
				u.profileNums[id], u.profileNames[next] = next, id
				next++
			}
		}
		if err := e.installAutomata(uid, u); err != nil {
			return err
		}
		e.changed = true
		if old != nil {
			oldAutomata, oldDecisions, oldKeys := old.automata, old.decisions, old.profileKeys
			newKeys := map[localfsProfileKey]bool{}
			for _, k := range u.profileKeys {
				newKeys[k] = true
			}
			e.retired = append(e.retired, func() {
				for _, k := range oldKeys {
					if !newKeys[k] {
						_ = e.objs.Profiles.Delete(k)
					}
				}
				for _, k := range oldDecisions {
					_ = e.objs.Decisions.Delete(k)
				}
				for _, id := range oldAutomata {
					_ = e.objs.Automata.Delete(id)
				}
			})
		}
	}
	// The prefilter follows the file system: rebuilt at every refresh.
	chains := make([]profile.KernelChain, 0, len(profiles)+1)
	for _, c := range profiles {
		chains = append(chains, c)
	}
	if all != nil {
		chains = append(chains, *all)
	}
	u.pre = u.policy.prefilter(chains, m.homeForUID(uid), localFS{
		exists: func(p string) bool { _, err := os.Stat(p); return err == nil },
		glob: func(p string) []string {
			out, _ := filepath.Glob(p)
			return out
		},
	})
	if err := e.installUser(uid, u, old); err != nil {
		return err
	}
	e.users[uid] = u
	return nil
}

// putAutomaton writes a under a new id and records it in u.
func (e *localEnforcer) putAutomaton(u *localUser, a *localAutomaton) (uint32, error) {
	id := e.nextID
	e.nextID++
	inner, err := ebpf.NewMap(&ebpf.MapSpec{Name: "gw_local_dfa", Type: ebpf.Hash, KeySize: 4, ValueSize: 1028, MaxEntries: dfaStateMax, Flags: unix.BPF_F_NO_PREALLOC})
	if err != nil {
		return 0, err
	}
	defer func() { _ = inner.Close() }()
	for i, row := range a.Rows {
		if err := inner.Put(uint32(i), row); err != nil { //nolint:gosec // bounded by dfaStateMax
			return 0, err
		}
	}
	if err := inner.Freeze(); err != nil {
		return 0, err
	}
	if err := e.objs.Automata.Put(id, inner); err != nil {
		return 0, err
	}
	u.automata = append(u.automata, id)
	return id, nil
}

// putChain writes a chain's automata and decision lists.
func (e *localEnforcer) putChain(u *localUser, c *localChain) (localfsChain, error) {
	var out localfsChain
	if c == nil {
		return out, nil
	}
	for gi := range c.groups {
		g := &c.groups[gi]
		id, err := e.putAutomaton(u, &g.auto)
		if err != nil {
			return out, err
		}
		for set := 1; set < len(g.decisions); set++ {
			k := localfsDecisionKey{Automaton: id, Set: uint32(set)} //nolint:gosec // set count fits
			if err := e.objs.Decisions.Put(k, toKernelDecision(&g.decisions[set])); err != nil {
				return out, err
			}
			u.decisions = append(u.decisions, k)
		}
		out.Automata[out.N] = id
		out.N++
	}
	return out, nil
}

// installAutomata writes u's chains and exception automaton under new
// ids: the profile chains into profiles, the rest into u.rec.
func (e *localEnforcer) installAutomata(uid uint32, u *localUser) error {
	p := u.policy
	for id, c := range p.profiles {
		kc, err := e.putChain(u, c)
		if err != nil {
			return err
		}
		k := localfsProfileKey{Uid: uid, Profile: u.profileNums[id]}
		if err := e.objs.Profiles.Put(k, kc); err != nil {
			return err
		}
		u.profileKeys = append(u.profileKeys, k)
	}
	all, err := e.putChain(u, p.all)
	if err != nil {
		return err
	}
	u.rec = localfsUser{All: all, Slow: p.slow, Classes: p.classes}
	if p.exe != nil {
		if u.rec.Exe, err = e.putAutomaton(u, p.exe); err != nil {
			return err
		}
	}
	return nil
}

func toKernelDecision(d *localDecision) localfsDecision {
	out := localfsDecision{N: d.N}
	for i := range d.E {
		out.E[i] = localfsEntry{Rule: d.E[i].Rule, Except: d.E[i].Except, Verdict: d.E[i].Verdict}
	}
	return out
}

// installUser writes uid's user record with its prefilter, and the
// prefilter's anchors and names (diffed against old).
func (e *localEnforcer) installUser(uid uint32, u *localUser, old *localUser) error {
	rec := u.rec
	rec.Always = u.pre.always
	affixes := func(m map[string]uint32, out *[8]localfsAffix) uint32 {
		n := uint32(0)
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if n == localSuffixMax {
				break
			}
			a := localfsAffix{Classes: m[k], Len: uint32(len(k))} //nolint:gosec // at most localSuffixLen
			for i := 0; i < len(k) && i < localSuffixLen; i++ {
				a.S[i] = int8(k[i])
			}
			out[n] = a
			n++
		}
		return n
	}
	rec.Nprefix = affixes(u.pre.prefixes, &rec.Prefix)
	rec.Nsuffix = affixes(u.pre.suffixes, &rec.Suffix)
	u.anchors = map[localfsAnchorKey]localfsAnchor{}
	for path, classes := range u.pre.anchors {
		var st unix.Stat_t
		if unix.Stat(path, &st) != nil {
			continue
		}
		k := localfsAnchorKey{Uid: uid, Ino: st.Ino}
		a := u.anchors[k]
		a.Classes |= classes
		a.Block |= u.pre.block[path]
		u.anchors[k] = a
	}
	u.names = map[localfsNameKey]uint32{}
	for name, classes := range u.pre.names {
		u.names[localNameKey(uid, name)] |= classes
	}
	// New entries before the user record points at new automata; stale
	// ones after.
	for k, a := range u.anchors {
		if old == nil || old.anchors[k] != a {
			if err := e.objs.Anchors.Put(k, a); err != nil {
				return err
			}
		}
	}
	for k, c := range u.names {
		if old == nil || old.names[k] != c {
			if err := e.objs.Names.Put(k, c); err != nil {
				return err
			}
		}
	}
	if err := e.objs.Users.Put(uid, rec); err != nil {
		return err
	}
	if old != nil {
		for k := range old.anchors {
			if _, ok := u.anchors[k]; !ok {
				_ = e.objs.Anchors.Delete(k)
			}
		}
		for k := range old.names {
			if _, ok := u.names[k]; !ok {
				_ = e.objs.Names.Delete(k)
			}
		}
	}
	return nil
}

// localNameKey is the names key of a file name: its length and the hash
// of its first 64 bytes (NAME_HEAD in the program).
func localNameKey(uid uint32, name string) localfsNameKey {
	head := name
	if len(head) > 64 {
		head = head[:64]
	}
	return localfsNameKey{Uid: uid, Len: uint32(len(name)), Hash: nameHash(head)} //nolint:gosec // name length fits
}

// remove drops uid's policy (its processes keep a profile number that
// no longer selects anything).
func (e *localEnforcer) remove(uid uint32) {
	u := e.users[uid]
	if u == nil {
		return
	}
	_ = e.objs.Users.Delete(uid)
	delete(e.users, uid)
	e.retired = append(e.retired, func() {
		for k := range u.anchors {
			_ = e.objs.Anchors.Delete(k)
		}
		for k := range u.names {
			_ = e.objs.Names.Delete(k)
		}
		for _, k := range u.profileKeys {
			_ = e.objs.Profiles.Delete(k)
		}
		for _, k := range u.decisions {
			_ = e.objs.Decisions.Delete(k)
		}
		for _, id := range u.automata {
			_ = e.objs.Automata.Delete(id)
		}
	})
}

// --- process profiles --------------------------------------------------------

// procChanged queues a process whose profile may have changed (an exec,
// a seed). Never blocks: a full queue is caught by the next refresh.
func (e *localEnforcer) procChanged(pid int32, pi procInfo) {
	select {
	case e.procs <- localProcWrite{pid, pi}:
	default:
		e.dropped.Add(1)
	}
}

func (e *localEnforcer) procLoop(m *Monitor, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-e.quit:
			return
		case w := <-e.procs:
			e.mu.Lock()
			e.writeProc(w.pid, w.pi)
			e.mu.Unlock()
		}
	}
}

// writeProc writes a process's profile and exception bits into its task
// storage when they differ. Called with e.mu held.
func (e *localEnforcer) writeProc(pid int32, pi procInfo) {
	u := e.users[pi.uid]
	if u == nil {
		return
	}
	want := localfsProc{Uid: pi.uid, Profile: u.profileNums[pi.local]}
	if u.policy.slow != 0 {
		self := pi.self
		if self == (engine.Identity{}) {
			self = pi.identity
		}
		want.Slow, want.SlowOk = u.policy.slowBits(self), 1
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(fd) }()
	// The pidfd names the process the tree entry is about (not a reused pid).
	if info, err := proc.StatIdentity(int(pid)); err != nil || info.StartTime != pi.start {
		return
	}
	var cur localfsProc
	lerr := e.objs.Procs.Lookup(int32(fd), &cur) //nolint:gosec // fd fits
	if lerr == nil && cur == want {
		return
	}
	if want.Profile == 0 && want.SlowOk == 0 && errors.Is(lerr, ebpf.ErrKeyNotExist) {
		return // no profile, nothing inherited
	}
	_ = e.objs.Procs.Update(int32(fd), &want, ebpf.UpdateAny) //nolint:gosec // fd fits
}

// --- records -----------------------------------------------------------------

// readLoop reads the records; emitLoop names each with its reader's
// image (at most localImageWait later).
func (e *localEnforcer) readLoop(m *Monitor) {
	events := make(chan localfsLocalEvent, localEventQueue)
	done := make(chan struct{})
	go func() { defer close(done); e.emitLoop(m, events) }()
	defer func() { close(events); <-done }()
	for {
		rec, err := e.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			select {
			case <-e.quit:
				return
			default:
			}
			continue
		}
		var ev localfsLocalEvent
		if err := decodeLocal(rec.RawSample, &ev); err != nil {
			continue
		}
		select {
		case events <- ev:
		default:
			e.queueLost.Add(1)
		}
	}
}

type localPending struct {
	ev       localfsLocalEvent
	deadline time.Time
}

func (e *localEnforcer) emitLoop(m *Monitor, events <-chan localfsLocalEvent) {
	var pending []localPending
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	drain := func(all bool) {
		now := time.Now()
		i := 0
		for ; i < len(pending); i++ {
			p := &pending[i]
			if !all && now.Before(p.deadline) && !m.imageReady(int32(p.ev.Pid), p.ev.Start, p.ev.ExeIno, localImageWait, &e.inos) { //nolint:gosec // kernel pid_t
				break
			}
			e.handle(m, &p.ev)
		}
		pending = append(pending[:0], pending[i:]...)
	}
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				drain(true)
				return
			}
			pending = append(pending, localPending{ev: ev, deadline: time.Now().Add(localImageWait)})
		case <-t.C:
		}
		drain(false)
	}
}

func decodeLocal(raw []byte, ev *localfsLocalEvent) error {
	return binary.Read(bytes.NewReader(raw), binary.NativeEndian, ev)
}

// localCString is a kernel string (a NUL-terminated char array).
func localCString(b []int8) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte(b[i])
	}
	return string(out)
}

// localOps are the operations of OP_* in localfs.bpf.c, as the captured
// events name them (engine.FsOpClass).
var localOps = [...]string{"open", "truncate", "create", "mkdir", "symlink", "unlink", "rename", "link", "setattr"}

func (e *localEnforcer) handle(m *Monitor, ev *localfsLocalEvent) {
	e.mu.Lock()
	u := e.users[ev.Uid]
	profileID := ""
	if u != nil {
		profileID = u.profileNames[ev.Profile]
	}
	e.mu.Unlock()
	path, target := localCString(ev.Path[:]), localCString(ev.Target[:])
	op, access := "open", ""
	if int(ev.Op) < len(localOps) {
		op = localOps[ev.Op]
	}
	if op == "open" {
		access = [...]string{"", "read", "write", "readwrite"}[ev.Access&3]
	}
	result := engine.ResultDeny
	if ev.Verdict == localWatch {
		result = engine.ResultWouldDeny
		if !e.claim(ev.Start, int(ev.Cls), path) {
			return // its captured event gave the row
		}
	}
	ref := ""
	if ev.Verdict != 4 { // unresolved: no rule decided
		chainProfile := profileID
		if ev.Chain == 1 {
			chainProfile = profile.AllID
		}
		ref = profile.FsRuleRef(chainProfile, int(ev.Rule), result)
	}
	m.emitKernelLocal(int32(ev.Pid), ev.Start, ev.Uid, path, target, op, access, ev.IsDir != 0, result, ref) //nolint:gosec // kernel pid_t
}

// status is the program's state and counters for Stats.
func (e *localEnforcer) status() LocalEnforceStats {
	var s LocalEnforceStats
	s.State = "bpf_lsm"
	if msg := e.installErr.Load(); msg != nil {
		s.State, s.Reason = "partial", *msg
	}
	var c [8]uint64
	for i := range c {
		_ = e.objs.Counts.Lookup(uint32(i), &c[i]) //nolint:gosec // small index
	}
	s.Lost, s.Busy, s.Unresolved, s.Refused, s.Watched, s.Deep = c[0]+e.queueLost.Load(), c[1], c[2], c[3], c[4], c[5]
	s.Truncated, s.ProcDropped = e.truncated.Load(), e.dropped.Load()
	e.mu.Lock()
	s.Users = len(e.users)
	e.mu.Unlock()
	return s
}

// localEnforceStatusOff is the state when the program is not running.
func localEnforceStatusOff(reason string) LocalEnforceStats {
	return LocalEnforceStats{State: "off", Reason: reason}
}
