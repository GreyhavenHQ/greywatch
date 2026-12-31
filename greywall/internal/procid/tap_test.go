package procid

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// The generic Tap with a fake process table. The platform Sources have
// their own tests.

const boot = "8a3c1f0e-1111-4222-8333-444455556666"

func sess(pid int, start uint64) string { return fmt.Sprintf("%s:%d:%d", boot, pid, start) }

// fakeSource is a process table.
type fakeSource struct {
	mu    sync.Mutex
	procs map[int]procinfo.Info // pid → live identity; Session carries the start
	execs map[int]procinfo.Info
	files map[string]string // image → hash
}

func (f *fakeSource) Exec(pid, ppid int, start uint64, image string) (Rec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.execs[pid]
	if !ok || (start != 0 && e.Session != sess(pid, start)) {
		return Rec{}, false
	}
	if ppid != 0 {
		e.PPID = ppid
	}
	return Rec{Info: e, Image: image}, true
}

func (f *fakeSource) Live(pid int, start uint64) (procinfo.Info, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.procs[pid]
	if !ok || p.Session != sess(pid, start) {
		return procinfo.Info{}, false
	}
	p.Session = ""
	return p, true
}

func (f *fakeSource) Image(info *procinfo.Info, image string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info.Hash = f.files[image]
	info.Signature = procinfo.SigSigned
}

func (f *fakeSource) Start(pid int) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.procs[pid]
	if !ok {
		return 0, false
	}
	_, start, ok := parseSession(p.Session)
	return start, ok
}

func (f *fakeSource) Session(pid int, start uint64) string { return sess(pid, start) }

// add puts a running process (and its exec record when exec) in the table.
func (f *fakeSource) add(pid, ppid int, start uint64, uid uint32, path string, exec bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.procs == nil {
		f.procs, f.execs = map[int]procinfo.Info{}, map[int]procinfo.Info{}
	}
	p := procinfo.Info{Session: sess(pid, start), PID: pid, PPID: ppid, UID: uid, Path: path, Args: []string{path}}
	f.procs[pid] = p
	if exec {
		f.execs[pid] = p
	}
}

func tag(uid uint32) *endpointwire.LocalTag {
	return &endpointwire.LocalTag{Profile: "default", UID: uid, Exe: "Vendor (CA)", ExePath: "/opt/tools/x"}
}

func run(t *testing.T, src Source) (*Tap, chan procinfo.Info) {
	t.Helper()
	out := make(chan procinfo.Info, 64)
	tap := New(src, func(i procinfo.Info) { out <- i }, func(uid uint32) bool { return uid >= 1000 }, Options{})
	tap.Start()
	t.Cleanup(tap.Stop)
	return tap, out
}

func next(t *testing.T, out chan procinfo.Info) procinfo.Info {
	t.Helper()
	select {
	case i := <-out:
		return i
	case <-time.After(5 * time.Second):
		t.Fatal("no Info emitted")
	}
	return procinfo.Info{}
}

func none(t *testing.T, out chan procinfo.Info) {
	t.Helper()
	select {
	case i := <-out:
		t.Fatalf("unexpected Info %+v", i)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestCreateThenFrames(t *testing.T) {
	s := sess(900, 133_000_000_000_000_000) // as the net and fs frames
	src := &fakeSource{
		execs: map[int]procinfo.Info{900: {Session: s, PID: 900, Path: "/opt/tools/x", Args: []string{`/opt/tools/x`, "--token", "t"}, Cwd: `/work/app`}},
		procs: map[int]procinfo.Info{900: {Session: s, PID: 900, PPID: 77, Path: "/opt/tools/x", Args: []string{"rewritten"}, Hash: "ab", TeamID: "Vendor (CA)", Signature: procinfo.SigSigned, Cwd: `/elsewhere`}},
	}
	tap, out := run(t, src)
	tap.Exec(900, 4, 133_000_000_000_000_000, `/opt/tools/x`)
	now := time.Now().UnixMilli()
	sink := Sink{Frames: nopFrames{}, Tap: tap}
	sink.NetEvent(endpointwire.NetEventFrame{TS: now, SessionID: s, Local: tag(1001)})
	got := next(t, out)
	if got.Session != s || got.UID != 1001 || got.PPID != 4 || !got.Started || got.Hash != "ab" || got.Signature != procinfo.SigSigned ||
		got.TeamID != "Vendor (CA)" || strings.Join(got.Args, " ") != `/opt/tools/x --token t` || got.Exe != "Vendor (CA)" ||
		got.Cwd != `/work/app` { // the folder at the exec, not the one now
		t.Fatalf("info %+v", got)
	}
	sink.FsEvent(endpointwire.FsEventFrame{TS: now, SessionID: s, Local: tag(1001)})
	sink.HTTPTxn(endpointwire.HTTPTxnFrame{TS: now, SessionID: s, Local: tag(1001)})
	none(t, out)

	// Gone: the creation record and the image the kernel reported.
	s2 := sess(901, 5)
	src.mu.Lock()
	src.execs[901] = procinfo.Info{Session: s2, PID: 901, Path: "/opt/tools/y", Args: []string{"y"}, Cwd: `/w`}
	src.files = map[string]string{`/opt/tools/y`: "cd"}
	src.mu.Unlock()
	tap.Exec(901, 900, 5, `/opt/tools/y`)
	sink.FsEvent(endpointwire.FsEventFrame{TS: now, SessionID: s2, Local: tag(1001)})
	got = next(t, out)
	if !got.Started || got.Hash != "cd" || got.PPID != 900 || got.Path != "/opt/tools/y" || got.Cwd != `/w` {
		t.Fatalf("gone %+v", got)
	}

	// Unknown and gone: the frame's identity only.
	sink.FsEvent(endpointwire.FsEventFrame{TS: now, SessionID: sess(902, 6), Local: tag(1001)})
	got = next(t, out)
	if got.Started || got.Path != "/opt/tools/x" || got.PID != 902 || got.Signature != procinfo.SigUnknown || got.TS != now {
		t.Fatalf("unknown %+v", got)
	}

	// Out of scope (a service account) and untagged frames: nothing.
	sink.FsEvent(endpointwire.FsEventFrame{TS: now, SessionID: sess(903, 6), Local: tag(5)})
	sink.NetEvent(endpointwire.NetEventFrame{TS: now, SessionID: sess(904, 6)})
	none(t, out)
}

func TestExecRingEviction(t *testing.T) {
	src := &fakeSource{execs: map[int]procinfo.Info{}}
	for i := 1; i <= maxExecs+10; i++ {
		src.execs[i] = procinfo.Info{Session: sess(i, 1), PID: i}
	}
	tap := New(src, func(procinfo.Info) {}, nil, Options{})
	for i := 1; i <= maxExecs+10; i++ {
		tap.Exec(i, 0, 1, "")
	}
	if len(tap.execs) != maxExecs {
		t.Fatalf("execs %d", len(tap.execs))
	}
	// Re-executing a session keeps it past its first slot's eviction.
	tap = New(src, func(procinfo.Info) {}, nil, Options{})
	tap.Exec(1, 0, 1, "")
	tap.Exec(1, 0, 1, "")
	for i := 2; i <= maxExecs; i++ {
		tap.Exec(i, 0, 1, "")
	}
	if _, ok := tap.execs[sess(1, 1)]; !ok {
		t.Fatal("re-executed session evicted with its old slot")
	}
}

func TestQueueFullRetries(t *testing.T) {
	tap := New(&fakeSource{}, func(procinfo.Info) {}, nil, Options{}) // not started: nothing drains
	now := time.Now().UnixMilli()
	for i := 1; i <= queueLen+1; i++ {
		tap.See(sess(i, 1), now, tag(1000))
	}
	if tap.Dropped() != 1 {
		t.Fatalf("dropped %d", tap.Dropped())
	}
	<-tap.q
	tap.See(sess(queueLen+1, 1), now, tag(1000)) // retried
	if tap.Dropped() != 1 || len(tap.q) != queueLen {
		t.Fatalf("retry: dropped %d queued %d", tap.Dropped(), len(tap.q))
	}
}

func TestParseSession(t *testing.T) {
	for _, c := range []struct {
		in    string
		pid   int
		start uint64
		ok    bool
	}{
		{boot + ":4242:777", 4242, 777, true},
		{"0f8a-1:12:0", 12, 0, true},
		{"4242:777", 0, 0, false},
		{"x:0:1", 0, 0, false},
		{"x:a:1", 0, 0, false},
		{"777", 0, 0, false},
		{"", 0, 0, false},
	} {
		pid, start, ok := parseSession(c.in)
		if pid != c.pid || start != c.start || ok != c.ok {
			t.Errorf("%q: %d %d %v", c.in, pid, start, ok)
		}
	}
}

// ExecLater reads on the tap's exec goroutine.
func TestExecLater(t *testing.T) {
	s := sess(80, 40)
	src := &fakeSource{execs: map[int]procinfo.Info{80: {Session: s, PID: 80, PPID: 3, Path: "/usr/bin/git", Args: []string{"git", "push"}}}}
	out := make(chan procinfo.Info, 4)
	tap := New(src, func(i procinfo.Info) { out <- i }, nil, Options{ExecQueue: true})
	tap.Start()
	t.Cleanup(tap.Stop)
	tap.ExecLater(80, 0, 40, "")
	deadline := time.Now().Add(5 * time.Second)
	for {
		tap.mu.Lock()
		_, ok := tap.execs[s]
		tap.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("exec not recorded")
		}
		time.Sleep(5 * time.Millisecond)
	}
	tap.See(s, time.Now().UnixMilli(), tag(1000))
	if got := next(t, out); !got.Started || strings.Join(got.Args, " ") != "git push" {
		t.Fatalf("info %+v", got)
	}
}

type nopFrames struct{ Frames }

func (nopFrames) NetEvent(endpointwire.NetEventFrame) {}
func (nopFrames) HTTPTxn(endpointwire.HTTPTxnFrame)   {}
func (nopFrames) FsEvent(endpointwire.FsEventFrame)   {}

// drain collects n Infos by session, exits under "exit:" (their order is
// not fixed).
func drain(t *testing.T, out chan procinfo.Info, n int) map[string]procinfo.Info {
	t.Helper()
	got := map[string]procinfo.Info{}
	for range n {
		i := next(t, out)
		if i.Ended != 0 {
			got["exit:"+i.Session] = i
			continue
		}
		got[i.Session] = i
	}
	return got
}

// Every exec of a user in scope is a row, without frames; its parents
// that have no row yet are identified too, up to a user out of scope.
func TestExecRowsAndAncestors(t *testing.T) {
	src := &fakeSource{}
	src.add(1, 0, 1, 0, "/sbin/init", false)
	src.add(30, 1, 5, 0, "/usr/sbin/sshd", false)         // root: never stored
	src.add(40, 30, 10, 1000, "/bin/bash", false)         // the login shell
	src.add(50, 40, 20, 1000, "/bin/bash", false)         // a subshell: forked, no exec
	src.add(60, 50, 30, 1000, "/usr/bin/git", true)       // executed
	src.add(61, 50, 31, 1000, "/usr/bin/ls", true)        // executed
	src.add(70, 71, 100, 1000, "/usr/bin/curl", true)     // its ppid is another process now
	src.add(71, 1, 200, 1000, "/usr/bin/reused", false)   // started after 70: not its parent
	src.add(80, 30, 40, 999, "/usr/bin/outofscope", true) // out of scope
	tap, out := run(t, src)

	tap.Exec(60, 0, 30, "")
	got := drain(t, out, 3)
	git, sub, login := got[sess(60, 30)], got[sess(50, 20)], got[sess(40, 10)]
	if !git.Started || git.ParentSession != sess(50, 20) || git.UID != 1000 || git.Path != "/usr/bin/git" {
		t.Fatalf("exec row %+v", git)
	}
	if sub.Started || sub.ParentSession != sess(40, 10) || sub.UID != 1000 || sub.Path != "/bin/bash" || sub.TS != git.TS {
		t.Fatalf("subshell %+v", sub)
	}
	if login.Started || login.ParentSession != sess(30, 5) || login.UID != 1000 {
		t.Fatalf("login shell %+v", login)
	}
	none(t, out) // sshd is root's

	// A sibling: its parent has a row already.
	tap.Exec(61, 0, 31, "")
	if got := next(t, out); got.Session != sess(61, 31) || got.ParentSession != sess(50, 20) {
		t.Fatalf("sibling %+v", got)
	}
	none(t, out)

	// A parent pid that started after the child is another process.
	tap.Exec(70, 0, 100, "")
	if got := next(t, out); got.ParentSession != "" || !got.Started {
		t.Fatalf("reused parent pid %+v", got)
	}
	none(t, out)

	tap.Exec(80, 0, 40, "")
	none(t, out)
}

// A process that still runs when its exec is read keeps the exec's thread:
// the live identity has none.
func TestExecThreadOfRunningProcess(t *testing.T) {
	const thread = "019f4b7c-0e2b-7d31-a1c4-5f6e7d8c9b0a"
	src := &fakeSource{}
	src.add(1, 0, 1, 0, "/sbin/init", false)
	src.add(40, 1, 10, 1000, "/bin/bash", true)
	e := src.execs[40]
	e.Thread = thread
	src.execs[40] = e
	tap, out := run(t, src)

	tap.Exec(40, 0, 10, "")
	if got := next(t, out); got.Session != sess(40, 10) || !got.Started || got.Thread != thread {
		t.Fatalf("exec row %+v", got)
	}
}

// Fork names the exact parent, also after re-parenting.
func TestForkParent(t *testing.T) {
	src := &fakeSource{}
	src.add(81, 1, 40, 1000, "/usr/bin/node", false)
	src.add(80, 1, 50, 1000, "/usr/bin/rg", true) // re-parented to init
	src.add(82, 1, 60, 1000, "/usr/bin/rg", true)
	tap, out := run(t, src)
	tap.Fork(80, 50, 81, 40, 1000)
	tap.Fork(82, 60, 81, 70, 1000) // the parent started after: ignored
	tap.Fork(83, 60, 81, 40, 0)    // root: ignored
	tap.Exec(80, 0, 50, "")
	got := drain(t, out, 2)
	if got[sess(80, 50)].ParentSession != sess(81, 40) || got[sess(81, 40)].Started {
		t.Fatalf("fork parent %+v", got)
	}
	tap.Exec(82, 0, 60, "")
	if got := next(t, out); got.ParentSession != "" {
		t.Fatalf("ignored fork %+v", got)
	}
	tap.mu.Lock()
	n := len(tap.forks)
	tap.mu.Unlock()
	if n != 1 {
		t.Fatalf("forks %d", n)
	}
}

func TestExits(t *testing.T) {
	src := &fakeSource{}
	src.add(90, 1, 7, 1000, "/usr/bin/claude", true)
	src.add(91, 1, 8, 1000, "/usr/bin/x", false)
	var mu sync.Mutex
	watched := map[int]int{}
	closed := false
	out := make(chan procinfo.Info, 16)
	tap := New(src, func(i procinfo.Info) { out <- i }, func(uid uint32) bool { return uid >= 1000 }, Options{
		Watch: func(pid int, _ uint64) { mu.Lock(); watched[pid]++; mu.Unlock() },
		Close: func() { closed = true },
	})
	tap.Start()

	tap.Exec(90, 0, 7, "")
	if got := next(t, out); got.Session != sess(90, 7) {
		t.Fatalf("row %+v", got)
	}
	tap.See(sess(91, 8), time.Now().UnixMilli(), tag(1000))
	next(t, out)
	tap.Exit(90, 6, 1)    // another incarnation
	tap.Exit(92, 0, 1)    // never identified
	tap.Exit(90, 7, 1234) // this one
	if got := next(t, out); !reflect.DeepEqual(got, procinfo.Exit(sess(90, 7), 1000, 90, 1234)) {
		t.Fatalf("exit %+v", got)
	}
	tap.Exit(90, 7, 1235) // once
	none(t, out)
	tap.Exit(91, 0, 0) // start unknown (proc connector): the identified one, now
	if got := next(t, out); got.Session != sess(91, 8) || got.Ended < time.Now().Add(-time.Minute).UnixMilli() {
		t.Fatalf("exit now %+v", got)
	}
	mu.Lock()
	if watched[90] != 1 || watched[91] != 1 {
		t.Fatalf("watched %v", watched)
	}
	mu.Unlock()

	// Queued exits are written by Stop, then the watches close.
	src.add(93, 1, 9, 1000, "/usr/bin/y", true)
	tap.Exec(93, 0, 9, "")
	next(t, out)
	tap.Exit(93, 9, 99)
	tap.Stop()
	if !closed {
		t.Fatal("Close not called")
	}
	select {
	case got := <-out:
		if got.Ended != 99 {
			t.Fatalf("at stop %+v", got)
		}
	default:
		t.Fatal("queued exit lost at Stop")
	}
}

func TestTrackRing(t *testing.T) {
	tap := New(&fakeSource{}, func(procinfo.Info) {}, nil, Options{})
	tap.track(1, 1, sess(1, 1), 1000)
	tap.track(1, 2, sess(1, 2), 1000) // pid reused: its new slot keeps it
	for i := 2; i < maxTracked; i++ {
		tap.track(i, 1, sess(i, 1), 1000)
	}
	if e, ok := tap.tracked[1]; !ok || e.start != 2 {
		t.Fatalf("pid 1 %+v %v", e, ok)
	}
	tap.track(maxTracked, 1, sess(maxTracked, 1), 1000)
	tap.track(maxTracked+1, 1, sess(maxTracked+1, 1), 1000)
	if _, ok := tap.tracked[1]; ok || len(tap.tracked) != maxTracked {
		t.Fatalf("ring: pid 1 kept, %d tracked", len(tap.tracked))
	}
}

// A long-running process (an agent) keeps its entry when
// the ring wraps, so its exit is still reported.
func TestTrackRingKeepsLive(t *testing.T) {
	src := &fakeSource{}
	src.add(1, 0, 5, 1000, "/usr/bin/claude", false)
	tap := New(src, func(procinfo.Info) {}, nil, Options{})
	tap.track(1, 5, sess(1, 5), 1000)
	for i := 2; i <= maxTracked+10; i++ {
		tap.track(i, 1, sess(i, 1), 1000) // gone processes (not in src)
	}
	if e, ok := tap.tracked[1]; !ok || e.start != 5 {
		t.Fatalf("live agent dropped: %+v %v", e, ok)
	}
	if len(tap.tracked) > maxTracked+1 {
		t.Fatalf("%d tracked", len(tap.tracked))
	}
}

// On Linux the exit can come before the queued exec is
// read; the exit is written when the process is tracked.
func TestExitBeforeTrack(t *testing.T) {
	src := &fakeSource{}
	out := make(chan procinfo.Info, 4)
	tap := New(src, func(i procinfo.Info) { out <- i }, nil, Options{})
	tap.Start()
	defer tap.Stop()
	tap.Exit(40, 3, 777) // not tracked yet
	tap.track(40, 3, sess(40, 3), 1000)
	if got := next(t, out); !reflect.DeepEqual(got, procinfo.Exit(sess(40, 3), 1000, 40, 777)) {
		t.Fatalf("exit %+v", got)
	}
	if _, ok := tap.tracked[40]; ok {
		t.Fatal("an exited process stays tracked")
	}
	tap.Exit(41, 3, 1)                  // another pid
	tap.track(41, 4, sess(41, 4), 1000) // another incarnation: no exit
	none(t, out)
}

func TestAlive(t *testing.T) {
	procs := map[int]uint64{10: 5}
	read := func(pid int) (uint64, bool, bool) {
		if pid == 13 {
			return 0, false, false // access denied
		}
		st, ok := procs[pid]
		return st, ok, true
	}
	for _, c := range []struct {
		s            string
		alive, known bool
	}{
		{sess(10, 5), true, true},
		{sess(10, 4), false, true}, // the pid is another process now
		{sess(11, 5), false, true}, // gone
		{sess(13, 5), false, false},
		{"other-boot:10:5", false, true},
		{"garbage", false, false},
	} {
		if a, k := Alive(c.s, boot, read); a != c.alive || k != c.known {
			t.Errorf("%s: %v %v", c.s, a, k)
		}
	}
	if _, k := Alive(sess(10, 5), "", read); k {
		t.Error("no boot id: known")
	}
}
