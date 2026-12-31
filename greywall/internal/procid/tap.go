// Package procid captures the identity of the processes of the users that
// have local stores: executable,
// program arguments, parent session and hash, one procinfo.Info per session
// per day, and an exit record when a process it identified ends.
//
// What feeds it:
//   - Exec: the platform's exec or process creation. An exec of a user in
//     scope is identified at once (every exec is a row); its record also
//     serves a later sight of the same session.
//   - See (the Sink wrapper): the session of every net, fs and http frame.
//     The first time a session shows up on a day, it is identified in the
//     background: from its exec record when there is one, else from the
//     running process (first sight: processes started before capture).
//   - Fork (Linux eBPF): the exact parent of a new process, for its exec.
//   - Exit: the end of a process (the platform's exit event, or the wait
//     that Options.Watch starts).
//
// A row names its parent session only when the parent started no later
// than the process (a reused pid is never a parent). A parent that has no
// row that day is identified too (ancestor fill), up to a user out of
// scope or pid 1.
//
// This package is the generic part; the
// platform reads are a Source (greywall/linux/internal/procid).
package procid

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// ProcSink is the local sink's side: it stores an Info in the store of
// Info.UID.
type ProcSink interface {
	Proc(procinfo.Info)
}

// Rec is what a Source read at exec for one session.
type Rec struct {
	// Session, PID, PPID, UID (0: unknown), Path, Args; Exec sets TS,
	// Started and ParentSession.
	Info  procinfo.Info
	Image string // the image to identify a gone process by
}

// rec is an exec record kept by the Tap.
type rec struct {
	Rec
	seq uint64
}

// Source reads process identity on one platform.
type Source interface {
	// Exec reads a just-executed process (ppid 0: read it; start 0: any
	// incarnation). false when pid is gone or another process.
	Exec(pid, ppid int, start uint64, image string) (Rec, bool)
	// Live identifies the running process pid created at start: path,
	// arguments, parent, uid (0: unknown), hash and signature. false when
	// it is gone.
	Live(pid int, start uint64) (procinfo.Info, bool)
	// Image adds the hash and signature of a gone process's image.
	Image(info *procinfo.Info, image string)
	// Start is the start time of the process that has pid now (a parent
	// check: cheap reads only).
	Start(pid int) (uint64, bool)
	// Session renders pid and start as the frames' session.
	Session(pid int, start uint64) string
}

// Options are the platform's choices.
type Options struct {
	// ExecQueue makes ExecLater read on a goroutine of its own (Linux: the
	// exec hook runs on fsmon's process event loop, and a cmdline read can
	// wait on the target's memory map lock). Without it ExecLater is Exec.
	ExecQueue bool
	// Watch (optional) is told once of each process whose exit the Tap
	// reports; the platform calls Exit when it ends (for example a wait on a
	// process handle). It runs on the caller of Exec or on the worker.
	Watch func(pid int, start uint64)
	// Close (optional) ends what Watch started; Stop calls it.
	Close func()
}

// execReq is an exec for ExecLater.
type execReq struct {
	pid, ppid int
	start     uint64
	image     string
}

// sight is a session to identify, with its owner (uid 0: an ancestor, its
// own user decides).
type sight struct {
	session      string
	ts           int64
	uid          uint32
	exe, exePath string
}

type seenKey struct {
	session string
	day     int
}

// procKey is one process incarnation.
type procKey struct {
	pid   int
	start uint64
}

// tracked is a process whose exit is reported.
type tracked struct {
	session string
	start   uint64
	uid     uint32
	seq     uint64
}

type trackSlot struct {
	pid int
	seq uint64
}

const (
	maxExecs   = 8192    // exec records kept for sessions not seen yet
	maxSeen    = 1 << 16 // (session, day) pairs remembered for dedupe
	queueLen   = 4096    // sessions waiting to be identified (every exec in scope)
	execLen    = 4096    // execs waiting for ExecLater's reads
	maxForks   = 8192    // fork parents kept for the following exec
	maxTracked = 1 << 15 // processes whose exit is reported
	exitLen    = 4096    // exit records waiting for the worker
	maxArgs    = 64      // argv entries kept per exec record (the writer keeps 64)
	maxArg     = 1 << 10 // bytes kept per argument (the writer keeps 1 KiB)
	maxExited  = 4096    // recent exits of processes not tracked yet
	// maxOtherArgs bounds the argv bytes of a record of another user's exec
	// (the ring then holds at most maxExecs × 8 KiB of them).
	maxOtherArgs = 8 << 10
)

// Tap dedupes sessions and identifies them in the background.
type Tap struct {
	src     Source
	emit    func(procinfo.Info)
	inScope func(uint32) bool
	now     func() time.Time
	watch   func(pid int, start uint64)
	unwatch func()

	mu    sync.Mutex
	seen  map[seenKey]sight
	execs map[string]rec
	ring  []string
	next  int
	seq   uint64
	// forks: a new process → its parent (Fork), a ring of maxForks.
	forks    map[procKey]procKey
	forkRing []procKey
	forkNext int
	// tracked: pid → the process identified with it, for Exit; a ring of
	// maxTracked (a pid's slot is dropped only if it still holds that seq).
	tracked   map[int]tracked
	trackRing []trackSlot
	trackNext int
	trackSeq  uint64
	// exited: recent exits of processes not tracked yet (Linux: the exit
	// can come before the queued exec is read), a ring of maxExited.
	exited     map[procKey]int64
	exitedRing []procKey
	exitedNext int

	q       chan sight
	execq   chan execReq // ExecLater's queue (nil: ExecLater is Exec)
	exitq   chan procinfo.Info
	stop    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once
	dropped atomic.Uint64
}

// New returns a Tap reading through src. emit nil: the Tap does nothing.
// inScope (nil: all) limits it to the users that have stores.
func New(src Source, emit func(procinfo.Info), inScope func(uint32) bool, opt Options) *Tap {
	t := &Tap{
		src: src, emit: emit, inScope: inScope, now: time.Now, watch: opt.Watch, unwatch: opt.Close,
		seen: map[seenKey]sight{}, execs: map[string]rec{}, ring: make([]string, maxExecs),
		forks: map[procKey]procKey{}, forkRing: make([]procKey, maxForks),
		tracked: map[int]tracked{}, trackRing: make([]trackSlot, maxTracked),
		exited: map[procKey]int64{}, exitedRing: make([]procKey, maxExited),
		q: make(chan sight, queueLen), exitq: make(chan procinfo.Info, exitLen), stop: make(chan struct{}),
	}
	if opt.ExecQueue {
		t.execq = make(chan execReq, execLen)
	}
	return t
}

// Start runs the identifying worker until Stop. A Tap without a sink (emit
// nil) does nothing.
func (t *Tap) Start() {
	if t == nil || t.emit == nil {
		return
	}
	t.wg.Add(1)
	go t.run()
	if t.execq != nil {
		t.wg.Add(1)
		go t.runExecs()
	}
}

// Stop ends the worker and waits for it (before the stores close). Exit
// records already queued are written.
func (t *Tap) Stop() {
	if t == nil || t.emit == nil {
		return
	}
	t.once.Do(func() {
		close(t.stop)
		t.wg.Wait()
		if t.unwatch != nil {
			t.unwatch()
		}
	})
	t.wg.Wait()
}

// Dropped counts sessions not identified, execs not read and exits not
// recorded because a queue was full.
func (t *Tap) Dropped() uint64 { return t.dropped.Load() }

func (t *Tap) run() {
	defer t.wg.Done()
	for {
		select {
		case <-t.stop:
			for {
				select {
				case x := <-t.exitq:
					t.emit(x)
				default:
					return
				}
			}
		case s := <-t.q:
			t.identify(s)
		case x := <-t.exitq:
			t.emit(x)
		}
	}
}

func (t *Tap) runExecs() {
	defer t.wg.Done()
	for {
		select {
		case <-t.stop:
			return
		case e := <-t.execq:
			t.Exec(e.pid, e.ppid, e.start, e.image)
		}
	}
}

// ExecLater is Exec on a goroutine of its own when the Tap has an exec
// queue: the caller (an event loop) never waits on a process's reads.
// Beyond the queue, execs are dropped (their sessions are then first
// sights).
func (t *Tap) ExecLater(pid, ppid int, start uint64, image string) {
	if t == nil || t.emit == nil {
		return
	}
	if t.execq == nil {
		t.Exec(pid, ppid, start, image)
		return
	}
	select {
	case t.execq <- execReq{pid, ppid, start, image}:
	default:
		t.dropped.Add(1)
	}
}

// wants reports whether uid's processes are stored.
func (t *Tap) wants(uid uint32) bool {
	return uid != 0 && (t.inScope == nil || t.inScope(uid))
}

// Exec records a process that has just executed (the platform's exec or
// process creation) and, for a user in scope, identifies it now (every exec is a row). Cheap reads only: no hashing, no process
// spawning.
func (t *Tap) Exec(pid, ppid int, start uint64, image string) {
	if t == nil || t.emit == nil {
		return
	}
	rr, ok := t.src.Exec(pid, ppid, start, image)
	if !ok {
		return
	}
	r := rec{Rec: rr}
	r.Info.TS = t.now().UnixMilli()
	r.Info.Started = true
	r.Info.Args = capArgs(r.Info.Args)
	_, st, parsed := parseSession(r.Info.Session)
	uid := r.Info.UID
	in := parsed && t.wants(uid)
	if !in {
		// Another user's exec gets no row, but its record stays: its
		// frames can belong to a user with a store (sudo, setuid). Kept
		// small, as there can be many.
		r.Info.Args = capArgsTotal(r.Info.Args, maxOtherArgs)
	}
	if in && r.Info.ParentSession == "" {
		r.Info.ParentSession = t.parentSession(pid, st, r.Info.PPID)
	}
	day := dayKey(r.Info.TS)
	k := seenKey{r.Info.Session, day}
	t.mu.Lock()
	t.seq++
	r.seq = t.seq
	if old := t.ring[t.next]; old != "" {
		if o, ok := t.execs[old]; ok && o.seq == t.seq-uint64(maxExecs) {
			delete(t.execs, old)
		}
	}
	t.ring[t.next] = r.Info.Session
	t.next = (t.next + 1) % maxExecs
	t.execs[r.Info.Session] = r
	// A session already seen today (a fork's frames before its exec) is
	// identified again, now with its exec record.
	s, again := t.seen[k]
	if !again && in {
		if len(t.seen) >= maxSeen {
			t.pruneSeenLocked(day)
		}
		s = sight{session: r.Info.Session, ts: r.Info.TS, uid: uid}
		t.seen[k] = s
	}
	t.mu.Unlock()
	if !again && !in {
		return
	}
	if in {
		t.track(pid, st, r.Info.Session, uid)
	}
	s.ts = r.Info.TS
	t.enqueue(s, day)
}

// Fork notes that the new process pid (started at start) was forked by
// ppid (started at pstart), so its exec names that exact parent. Cheap: it
// runs on the platform's event loop.
func (t *Tap) Fork(pid int, start uint64, ppid int, pstart uint64, uid uint32) {
	if t == nil || t.emit == nil || pid <= 0 || ppid <= 0 || pid == ppid || start == 0 || pstart == 0 || pstart > start || !t.wants(uid) {
		return
	}
	k := procKey{pid, start}
	t.mu.Lock()
	if old := t.forkRing[t.forkNext]; old.pid != 0 {
		delete(t.forks, old)
	}
	t.forkRing[t.forkNext] = k
	t.forkNext = (t.forkNext + 1) % maxForks
	t.forks[k] = procKey{ppid, pstart}
	t.mu.Unlock()
}

// Exit records the end of pid (started at start; 0: whichever this Tap
// identified with pid) at ended (unix ms; 0: now), if this Tap identified
// it. Cheap: it runs on the platform's event loop; the record is written
// by the worker.
func (t *Tap) Exit(pid int, start uint64, ended int64) {
	if t == nil || t.emit == nil || pid <= 0 {
		return
	}
	if ended <= 0 {
		ended = t.now().UnixMilli()
	}
	t.mu.Lock()
	e, ok := t.tracked[pid]
	if !ok || (start != 0 && e.start != start) {
		if start != 0 {
			// Not tracked yet: track writes the exit when it comes.
			k := procKey{pid, start}
			if old := t.exitedRing[t.exitedNext]; old.pid != 0 {
				delete(t.exited, old)
			}
			t.exitedRing[t.exitedNext] = k
			t.exitedNext = (t.exitedNext + 1) % maxExited
			t.exited[k] = ended
		}
		t.mu.Unlock()
		return
	}
	delete(t.tracked, pid)
	t.mu.Unlock()
	select {
	case t.exitq <- procinfo.Exit(e.session, e.uid, pid, ended):
	default:
		t.dropped.Add(1)
	}
}

// track remembers pid's process for Exit and starts the platform's watch
// once per process.
func (t *Tap) track(pid int, start uint64, session string, uid uint32) {
	t.mu.Lock()
	if e, ok := t.tracked[pid]; ok && e.session == session {
		t.mu.Unlock()
		return
	}
	if ended, gone := t.exited[procKey{pid, start}]; gone && start != 0 {
		// It exited before it was tracked: its exit now.
		delete(t.exited, procKey{pid, start})
		t.mu.Unlock()
		select {
		case t.exitq <- procinfo.Exit(session, uid, pid, ended):
		default:
			t.dropped.Add(1)
		}
		return
	}
	t.trackSeq++
	if old := t.trackRing[t.trackNext]; old.seq != 0 {
		if e, ok := t.tracked[old.pid]; ok && e.seq == old.seq {
			// The oldest slot: a process still running keeps its entry (a
			// long agent must get its exit); the map is bounded below.
			if st, ok := t.src.Start(old.pid); !ok || st != e.start {
				delete(t.tracked, old.pid)
			}
		}
	}
	if len(t.tracked) >= 2*maxTracked {
		t.sweepTrackedLocked()
	}
	t.trackRing[t.trackNext] = trackSlot{pid, t.trackSeq}
	t.trackNext = (t.trackNext + 1) % maxTracked
	t.tracked[pid] = tracked{session: session, start: start, uid: uid, seq: t.trackSeq}
	t.mu.Unlock()
	if t.watch != nil {
		t.watch(pid, start)
	}
}

// sweepTrackedLocked drops tracked processes that are gone (their exit was
// lost), and if that is not enough all of them but the newest maxTracked.
func (t *Tap) sweepTrackedLocked() {
	for pid, e := range t.tracked {
		if st, ok := t.src.Start(pid); !ok || st != e.start {
			delete(t.tracked, pid)
		}
	}
	if len(t.tracked) < 2*maxTracked {
		return
	}
	for pid, e := range t.tracked {
		if e.seq+maxTracked <= t.trackSeq {
			delete(t.tracked, pid)
		}
	}
}

// parentSession is the session of pid's parent: the one Fork reported,
// else the process that has ppid now if it started no later than pid.
func (t *Tap) parentSession(pid int, start uint64, ppid int) string {
	t.mu.Lock()
	p, ok := t.forks[procKey{pid, start}]
	t.mu.Unlock()
	if ok {
		return t.src.Session(p.pid, p.start)
	}
	if ppid <= 0 || ppid == pid {
		return ""
	}
	ps, ok := t.src.Start(ppid)
	if !ok || ps > start {
		return ""
	}
	return t.src.Session(ppid, ps)
}

// See notes the session of a frame owned by l.UID. The first sight of a
// session on a day queues it for identification; later ones cost a map
// lookup.
func (t *Tap) See(session string, ts int64, l *endpointwire.LocalTag) {
	if t == nil || t.emit == nil || session == "" || l == nil || l.UID == 0 {
		return
	}
	if t.inScope != nil && !t.inScope(l.UID) {
		return
	}
	day := dayKey(ts)
	k := seenKey{session, day}
	s := sight{session: session, ts: ts, uid: l.UID, exe: l.Exe, exePath: l.ExePath}
	t.mu.Lock()
	if _, ok := t.seen[k]; ok {
		t.mu.Unlock()
		return
	}
	if len(t.seen) >= maxSeen {
		t.pruneSeenLocked(day)
	}
	t.seen[k] = s
	t.mu.Unlock()
	t.enqueue(s, day)
}

func (t *Tap) enqueue(s sight, day int) {
	select {
	case t.q <- s:
	default:
		// Not identified: forget the sight so a later frame retries.
		t.dropped.Add(1)
		t.mu.Lock()
		delete(t.seen, seenKey{s.session, day})
		t.mu.Unlock()
	}
}

// pruneSeenLocked drops the days before day, or everything if that is not
// enough.
func (t *Tap) pruneSeenLocked(day int) {
	for k := range t.seen {
		if k.day < day {
			delete(t.seen, k)
		}
	}
	if len(t.seen) >= maxSeen {
		t.seen = map[seenKey]sight{}
	}
}

// identify builds and emits the Info of one sighted session.
func (t *Tap) identify(s sight) {
	pid, start, ok := parseSession(s.session)
	if !ok {
		return
	}
	t.mu.Lock()
	r, hasExec := t.execs[s.session]
	t.mu.Unlock()
	info, alive := t.src.Live(pid, start)
	uid := s.uid
	if uid == 0 { // an ancestor: stored only for a user in scope
		switch {
		case alive:
			uid = info.UID
		case hasExec:
			uid = r.Info.UID
		}
		if !t.wants(uid) {
			return
		}
	}
	switch {
	case alive && hasExec:
		// The exec's arguments and parent: argv can since have been
		// rewritten, and the parent re-parented.
		info.Args = r.Info.Args
		if r.Info.PPID != 0 {
			info.PPID = r.Info.PPID
		}
		if info.Path == "" {
			info.Path = r.Info.Path
		}
		// The working folder at the exec, not the one now.
		if r.Info.Cwd != "" {
			info.Cwd = r.Info.Cwd
		}
		info.ParentSession = r.Info.ParentSession
		// The live identity has no thread: only the exec read it.
		info.Thread = r.Info.Thread
	case hasExec:
		info = r.Info
		t.src.Image(&info, r.Image)
	case !alive:
		info = procinfo.Info{PID: pid}
	}
	info.Session = s.session
	info.PID = pid
	info.UID = uid
	info.Exe = s.exe
	if info.Path == "" {
		info.Path = s.exePath
	}
	if info.Signature == "" {
		info.Signature = procinfo.SigUnknown
	}
	if info.ParentSession == "" && (alive || hasExec) {
		info.ParentSession = t.parentSession(pid, start, info.PPID)
	}
	// Started rows carry the exec time; a row is stored in the day of its
	// ts, so a session first seen on a later day is a first sight there.
	if hasExec && dayKey(r.Info.TS) == dayKey(s.ts) {
		info.TS, info.Started = r.Info.TS, true
	} else {
		info.TS, info.Started = s.ts, false
	}
	if alive || hasExec {
		t.track(pid, start, s.session, uid)
	}
	t.emit(info)
	t.fill(info)
}

// fill queues the identification of info's parent when it has no row that
// day (the ancestor fill): a subshell that forked without an
// exec is then in the tree. The parent's own row fills its parent in turn.
func (t *Tap) fill(info procinfo.Info) {
	if info.ParentSession == "" {
		return
	}
	ppid, _, ok := parseSession(info.ParentSession)
	if !ok || ppid <= 1 {
		return
	}
	day := dayKey(info.TS)
	k := seenKey{info.ParentSession, day}
	s := sight{session: info.ParentSession, ts: info.TS}
	t.mu.Lock()
	if _, seen := t.seen[k]; seen {
		t.mu.Unlock()
		return
	}
	if len(t.seen) >= maxSeen {
		t.pruneSeenLocked(day)
	}
	t.seen[k] = s
	t.mu.Unlock()
	t.enqueue(s, day)
}

// splitSession splits "<boot>:<pid>:<start>" (proc.SessionID).
func splitSession(s string) (boot string, pid int, start uint64, ok bool) {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return "", 0, 0, false
	}
	j := strings.LastIndexByte(s[:i], ':')
	if j < 0 {
		return "", 0, 0, false
	}
	p, err := strconv.Atoi(s[j+1 : i])
	if err != nil || p <= 0 {
		return "", 0, 0, false
	}
	st, err := strconv.ParseUint(s[i+1:], 10, 64)
	if err != nil {
		return "", 0, 0, false
	}
	return s[:j], p, st, true
}

// parseSession is splitSession without the boot.
func parseSession(s string) (pid int, start uint64, ok bool) {
	_, pid, start, ok = splitSession(s)
	return pid, start, ok
}

// Alive answers api.Config.Alive on this boot: start reads
// the start time of the process that has pid now (running false: no such
// process; known false: the host cannot tell). A session of another boot
// has ended.
func Alive(session, boot string, start func(pid int) (st uint64, running, known bool)) (alive, known bool) {
	b, pid, st, ok := splitSession(session)
	if !ok || boot == "" {
		return false, false
	}
	if b != boot {
		return false, true
	}
	cur, running, known := start(pid)
	if !known {
		return false, false
	}
	return running && cur == st, true
}

// dayKey is the local day of ts as yyyymmdd (the stores' days are local).
func dayKey(ts int64) int {
	y, m, d := time.UnixMilli(ts).Date()
	return y*10000 + int(m)*100 + d
}

// capArgsTotal keeps the arguments that fit in max bytes in all.
func capArgsTotal(args []string, max int) []string {
	n := 0
	for i, a := range args {
		if n+len(a) > max {
			return args[:i]
		}
		n += len(a)
	}
	return args
}

// capArgs bounds what an exec record holds until it is stored.
func capArgs(args []string) []string {
	if len(args) > maxArgs {
		args = args[:maxArgs]
	}
	for i, a := range args {
		if len(a) > maxArg {
			args[i] = a[:maxArg]
		}
	}
	return args
}

// Frames is the host's capture sink (localsink.Sink).
type Frames interface {
	NetEvent(endpointwire.NetEventFrame)
	HTTPTxn(endpointwire.HTTPTxnFrame)
	FsEvent(endpointwire.FsEventFrame)
}

// Sink passes every frame on to Frames after the Tap has seen its session.
type Sink struct {
	Frames
	Tap *Tap
}

// NetEvent sees the frame's session and passes it on.
func (s Sink) NetEvent(f endpointwire.NetEventFrame) {
	s.Tap.See(f.SessionID, f.TS, f.Local)
	s.Frames.NetEvent(f)
}

// HTTPTxn sees the frame's session and passes it on.
func (s Sink) HTTPTxn(f endpointwire.HTTPTxnFrame) {
	s.Tap.See(f.SessionID, f.TS, f.Local)
	s.Frames.HTTPTxn(f)
}

// FsEvent sees the frame's session and passes it on.
func (s Sink) FsEvent(f endpointwire.FsEventFrame) {
	s.Tap.See(f.SessionID, f.TS, f.Local)
	s.Frames.FsEvent(f)
}
