package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// resetIdent clears identity state and turns capture on without the worker,
// so a test reads queued lookups from identQ itself.
func resetIdent(t *testing.T) {
	t.Helper()
	identMu.Lock()
	identByPID = map[int32]identClaim{}
	identMu.Unlock()
	for len(identQ) > 0 {
		<-identQ
	}
	identOn.Store(true)
	t.Cleanup(func() {
		identOn.Store(false)
		for len(identQ) > 0 {
			<-identQ
		}
	})
}

// drainLines splits the buffer into identity lines and fs frames.
func drainLines(t *testing.T) (procs []procinfo.Info, frames []endpointwire.FsEventFrame) {
	t.Helper()
	bufMu.Lock()
	raw := string(buf)
	buf = buf[:0]
	bufMu.Unlock()
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var k struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal([]byte(line), &k); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		if k.Kind == procLineKind {
			var pl procLine
			if err := json.Unmarshal([]byte(line), &pl); err != nil {
				t.Fatal(err)
			}
			procs = append(procs, pl.Proc)
			continue
		}
		var f endpointwire.FsEventFrame
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
	}
	return procs, frames
}

func TestClassifySignature(t *testing.T) {
	for _, c := range []struct {
		name      string
		platform  bool
		flags     uint32
		known     bool
		sid, team string
		want      string
	}{
		{"platform field", true, csValid | csSigned, true, "com.apple.ls", "", procinfo.SigApple},
		{"platform flag", false, csValid | csSigned | csPlatformBinary, true, "com.apple.ls", "", procinfo.SigApple},
		{"adhoc", false, csValid | csSigned | csAdhoc, true, "a.out-1234", "", procinfo.SigAdHoc},
		{"linker signed", false, csValid | csSigned | csLinkerSigned, true, "a.out-1234", "", procinfo.SigAdHoc},
		{"developer id", false, csValid | csSigned, true, "com.example.app", "ABCDE12345", procinfo.SigSigned},
		{"team but invalid", false, csSigned, true, "com.example.app", "ABCDE12345", procinfo.SigUnknown},
		{"unsigned", false, 0, true, "", "", procinfo.SigUnsigned},
		{"valid, no team", false, csValid | csSigned, true, "com.example.tool", "", procinfo.SigUnknown},
		{"flags unknown", false, 0, false, "", "", procinfo.SigUnknown},
		{"flags unknown, team", false, 0, false, "com.example.app", "ABCDE12345", procinfo.SigUnknown},
	} {
		if got := classifySignature(c.platform, c.flags, c.known, c.sid, c.team); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNormHash(t *testing.T) {
	if normHash(strings.Repeat("0", 40)) != "" || normHash("") != "" {
		t.Fatal("zero hash kept")
	}
	if h := "0a" + strings.Repeat("0", 38); normHash(h) != h {
		t.Fatal("real hash dropped")
	}
}

// procArgs2 builds a KERN_PROCARGS2 buffer as the kernel lays it out.
func procArgs2(execPath string, pad int, argv, env []string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(argv)))
	b = append(append(b, execPath...), 0)
	b = append(b, make([]byte, pad)...)
	for _, s := range append(append([]string{}, argv...), env...) {
		b = append(append(b, s...), 0)
	}
	return append(b, make([]byte, 16)...)
}

func TestParseProcArgs2(t *testing.T) {
	argv := []string{"/usr/bin/git", "-C", "/Users/dev/repo", "status"}
	b := procArgs2("/usr/bin/git", 7, argv, []string{"HOME=/Users/dev", "TOKEN=secret"})
	if got := parseProcArgs2(b); strings.Join(got, "\x00") != strings.Join(argv, "\x00") {
		t.Fatalf("argv = %q", got)
	}
	// Caps: 64 arguments, 1 KiB each, cut on a rune boundary.
	var many []string
	for i := 0; i < 80; i++ {
		many = append(many, "a")
	}
	many[0] = strings.Repeat("x", identMaxArg-1) + "é" // 2-byte rune across the cut
	got := parseProcArgs2(procArgs2("/bin/x", 0, many, nil))
	if len(got) != identMaxArgs || got[0] != strings.Repeat("x", identMaxArg-1) {
		t.Fatalf("caps: %d args, first %d bytes", len(got), len(got[0]))
	}
	// Malformed buffers do not panic.
	for _, b := range [][]byte{nil, {1, 0}, {2, 0, 0, 0, 'x'}, {0, 0, 0, 0, 'x', 0}} {
		_ = parseProcArgs2(b)
	}
	// argc larger than what follows: stop at the end.
	if got := parseProcArgs2(procArgs2("/bin/x", 0, []string{"x"}, nil)[:12]); len(got) > 1 {
		t.Fatalf("short buffer: %q", got)
	}
}

// The live lookup on this test process: argv from KERN_PROCARGS2, the
// incarnation, and a signature class (the Go linker signs ad hoc on arm64).
func TestIdentResolveSelf(t *testing.T) {
	rp, ok := identResolve(int32(os.Getpid()))
	if !ok {
		t.Fatal("own process not resolved")
	}
	if rp.pidversion == 0 || rp.euid != uint32(os.Geteuid()) || rp.ppid != int32(os.Getppid()) {
		t.Fatalf("resolved %+v", rp)
	}
	exe, _ := os.Executable()
	if r1, _ := filepath.EvalSymlinks(exe); rp.path != r1 && rp.path != exe {
		t.Fatalf("path %q, want %q", rp.path, exe)
	}
	if len(rp.args) == 0 || len(rp.args) != min(len(os.Args), identMaxArgs) || rp.args[len(rp.args)-1] != capArg(os.Args[len(rp.args)-1]) {
		t.Fatalf("args %q, os.Args %q", rp.args, os.Args)
	}
	sig := classifySignature(false, rp.csflags, rp.csOK, rp.signingID, rp.teamID)
	if runtime.GOARCH == "arm64" && sig != procinfo.SigAdHoc {
		t.Fatalf("signature %q (flags %#x ok %v), want adhoc", sig, rp.csflags, rp.csOK)
	}
	if _, ok := identResolve(-1); ok {
		t.Fatal("pid -1 resolved")
	}
}

// The identity line of an exec carries the same session string and exe as
// the fs frames of that process, and its first frame queues no lookup.
func TestExecIdentMatchesFrames(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	onExec(400, 1, editorID, 7, testUID, 0)
	onExecIdent(procinfo.Info{
		Session: sessionID(bootUUID, 400, 7), TS: 1000, PID: 400, PPID: 1, UID: testUID,
		Path: editorID.Path, SigningID: editorID.SigningID, TeamID: "ABCDE12345",
		Args: []string{"Editor", "--token", "x"}, Hash: strings.Repeat("ab", 20),
	}, false, csValid|csSigned)
	onFsEvent(400, "write", "/Users/dev/notes.txt", "", "", false, 1001, 7, testUID, 1, 0)

	procs, frames := drainLines(t)
	if len(procs) != 1 || len(frames) != 1 {
		t.Fatalf("procs %d frames %d", len(procs), len(frames))
	}
	p, f := procs[0], frames[0]
	if p.Session != f.SessionID || p.Exe != f.Local.Exe || p.UID != f.Local.UID {
		t.Fatalf("proc %+v vs frame session %q tag %+v", p, f.SessionID, f.Local)
	}
	if !p.Started || p.Signature != procinfo.SigSigned || len(p.Args) != 3 || p.Hash == "" {
		t.Fatalf("proc %+v", p)
	}
	if len(identQ) != 0 {
		t.Fatal("frame of an exec'd session queued a lookup")
	}

	// A descendant execs another image: its fs frames keep the ancestor's
	// identity (onExec), the line names the real image, as its net frames do.
	onFork(401, 400, 8, testUID, 7)
	onExec(401, 400, engine.Identity{Path: "/usr/bin/git", SigningID: "com.apple.git"}, 9, testUID, 7)
	onExecIdent(procinfo.Info{Session: sessionID(bootUUID, 401, 9), PID: 401, UID: testUID, Path: "/usr/bin/git", SigningID: "com.apple.git"}, true, csValid)
	onFsEvent(401, "write", "/Users/dev/repo/.git/index", "", "", false, 1002, 9, testUID, 400, 7)
	procs, frames = drainLines(t)
	if len(procs) != 1 || len(frames) != 1 || procs[0].Session != frames[0].SessionID ||
		procs[0].Exe != "com.apple.git" || frames[0].Local.Exe != editorID.SigningID ||
		procs[0].Path != "/usr/bin/git" || procs[0].Signature != procinfo.SigApple {
		t.Fatalf("descendant: procs %+v frames %+v", procs, frames)
	}
}

func TestExecIdentSkipsUserWithoutLayer(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	if identWanted(testUID + 1) {
		t.Fatal("wanted for a uid with no layer")
	}
	if !identWanted(testUID) {
		t.Fatal("not wanted for the layer's uid")
	}
	onExecIdent(procinfo.Info{Session: sessionID(bootUUID, 410, 1), PID: 410, UID: testUID + 1, Path: "/bin/ls"}, true, 0)
	if procs, _ := drainLines(t); len(procs) != 0 {
		t.Fatalf("emitted %+v", procs)
	}
	identOn.Store(false)
	if identWanted(testUID) {
		t.Fatal("wanted while capture is off")
	}
}

// A frame of a session with no identity queues one lookup; more frames of
// that session do not; its end forgets it; a full queue releases the claim.
func TestFirstSightQueuesOnce(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	treeMu.Lock()
	tree[420] = procInfo{identity: editorID, pidversion: 5, uid: testUID, local: "default"}
	treeMu.Unlock()
	for i := 0; i < 3; i++ {
		onFsEvent(420, "write", "/Users/dev/f"+string(rune('a'+i)), "", "", false, int64(2000+i), 5, testUID, 1, 0)
	}
	if len(identQ) != 1 {
		t.Fatalf("queued %d, want 1", len(identQ))
	}
	r := <-identQ
	if r.session != sessionID(bootUUID, 420, 5) || r.pidversion != 5 || r.uid != testUID || r.ts != 2000 {
		t.Fatalf("req %+v", r)
	}
	identEnd(420, 5, 3000)
	identFirstSight(r.session, 420, 5, testUID, 3000)
	if len(identQ) != 1 {
		t.Fatal("no lookup after exit forgot the pid")
	}
	<-identQ

	for i := 0; i < identQueueLen; i++ {
		identQ <- identReq{}
	}
	identFirstSight(sessionID(bootUUID, 421, 1), 421, 1, testUID, 1)
	identMu.Lock()
	_, claimed := identByPID[421]
	identMu.Unlock()
	if claimed {
		t.Fatal("claim kept although the lookup was dropped")
	}

	identOn.Store(false)
	identFirstSight(sessionID(bootUUID, 422, 1), 422, 1, testUID, 1)
	identMu.Lock()
	_, claimed = identByPID[422]
	identMu.Unlock()
	if claimed {
		t.Fatal("claimed while capture is off")
	}
}

func TestIdentLookup(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	live := runningProc{
		pidversion: 12, euid: testUID, ppid: 1, csflags: csValid | csSigned, csOK: true,
		path: "/Applications/Editor.app/Contents/MacOS/Editor", signingID: "com.example.editor",
		teamID: "ABCDE12345", cdhash: strings.Repeat("cd", 20), args: []string{"Editor"},
		cwd: "/Users/me/work",
	}
	resolve := func(int32) (runningProc, bool) { return live, true }

	// Frame request: the frame's session string is kept as is.
	p, ok := identLookup(identReq{session: "boot:430:12", pid: 430, pidversion: 12, uid: testUID, ts: 5}, resolve)
	if !ok || p.Session != "boot:430:12" || p.Exe != "com.example.editor" || p.Started || p.Signature != procinfo.SigSigned ||
		p.TS != 5 || p.PPID != 1 || len(p.Args) != 1 || p.Hash == "" || p.Cwd != "/Users/me/work" {
		t.Fatalf("frame lookup %+v %v", p, ok)
	}
	// Unknown frame pidversion (seeded entry): the live process is accepted.
	if _, ok := identLookup(identReq{session: "boot:430:0", pid: 430, uid: testUID}, resolve); !ok {
		t.Fatal("pidversion 0 refused")
	}
	// Another incarnation: dropped.
	if _, ok := identLookup(identReq{session: "boot:430:11", pid: 430, pidversion: 11, uid: testUID}, resolve); ok {
		t.Fatal("other incarnation accepted")
	}
	// Gone.
	if _, ok := identLookup(identReq{pid: 430, uid: testUID}, func(int32) (runningProc, bool) { return runningProc{}, false }); ok {
		t.Fatal("gone process accepted")
	}
	// Seed request: the session is built from the live pidversion and
	// claimed.
	p, ok = identLookup(identReq{pid: 430, uid: testUID, ts: 6}, resolve)
	if !ok || p.Session != sessionID(bootUUID, 430, 12) || p.TS != 6 {
		t.Fatalf("seed lookup %+v %v", p, ok)
	}
	if _, ok := identLookup(identReq{pid: 430, uid: testUID}, resolve); ok {
		t.Fatal("seed lookup of a claimed session emitted twice")
	}
	// No layer for the uid: dropped.
	if _, ok := identLookup(identReq{pid: 431, uid: testUID + 1}, resolve); ok {
		t.Fatal("uid without a layer accepted")
	}
}

// The seed walk queues this user's running processes (this test process
// among them) and skips pids that already have an identity.
func TestIdentSeedQueuesRunning(t *testing.T) {
	reset(t)
	resetIdent(t)
	uid := uint32(os.Geteuid())
	self := int32(os.Getpid())
	identMu.Lock()
	identByPID[int32(os.Getppid())] = identClaim{session: "known"}
	identMu.Unlock()
	identSeed(uid)
	found := false
	for len(identQ) > 0 {
		r := <-identQ
		if r.session != "" || r.uid != uid || r.pid == int32(os.Getppid()) {
			t.Fatalf("seed req %+v", r)
		}
		found = found || r.pid == self
	}
	if !found {
		t.Fatal("this process was not queued")
	}
}

// The NE core builds net frame sessions as unix.Sysctl("kern.bootsessionuuid")
// + ":pid:pidversion" (core/netevents_darwin.go); identity lines use this
// package's sessionID, so both must agree byte for byte.
func TestSessionMatchesNEFormat(t *testing.T) {
	ne, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil || ne == "" {
		t.Skipf("no boot session uuid: %v", err)
	}
	if got, want := sessionID(bootUUID, 42, 7), fmt.Sprintf("%s:%d:%d", ne, 42, 7); got != want {
		t.Fatalf("session %q, NE %q", got, want)
	}
}

func TestParseSession(t *testing.T) {
	boot := "5B1C3A9E-0000-4000-8000-000000000001"
	b, pid, pv, ok := parseSession(sessionID(boot, 4321, 98765))
	if !ok || b != boot || pid != 4321 || pv != 98765 {
		t.Fatalf("parsed %q %d %d %v", b, pid, pv, ok)
	}
	if _, pid, pv, ok := parseSession(":7:0"); !ok || pid != 7 || pv != 0 {
		t.Fatal("empty boot (sysctl failure) refused")
	}
	for _, s := range []string{"", "x", "a:b", "a:1", "a:x:1", "a:1:x", "a:1:-1", "a:99999999999:1"} {
		if _, _, _, ok := parseSession(s); ok {
			t.Errorf("%q parsed", s)
		}
	}
}

// An exec row carries the parent's session from the C side, and a parent
// with no identity yet is queued once (ancestor fill); pid 1 and a pid with
// a claim are not.
func TestExecIdentParentAndAncestorFill(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	parent := sessionID(bootUUID, 500, 40)
	child := procinfo.Info{
		Session: sessionID(bootUUID, 501, 41), TS: 7000, PID: 501, PPID: 500, UID: testUID,
		Path: "/bin/zsh", ParentSession: parent,
	}
	onExecIdent(child, true, csValid)
	procs, _ := drainLines(t)
	if len(procs) != 1 || procs[0].ParentSession != parent {
		t.Fatalf("procs %+v", procs)
	}
	if len(identQ) != 1 {
		t.Fatalf("queued %d, want the parent", len(identQ))
	}
	r := <-identQ
	if r.session != parent || r.pid != 500 || r.pidversion != 40 || r.uid != 0 || r.ts != 7000 {
		t.Fatalf("parent req %+v", r)
	}

	// A sibling: the parent is claimed (queued), no second lookup.
	sib := child
	sib.Session, sib.PID = sessionID(bootUUID, 502, 42), 502
	onExecIdent(sib, true, csValid)
	// launchd as parent, and no parent: nothing to fill.
	orphan := child
	orphan.Session, orphan.PID, orphan.ParentSession = sessionID(bootUUID, 503, 43), 503, sessionID(bootUUID, 1, 1)
	onExecIdent(orphan, true, csValid)
	none := child
	none.Session, none.PID, none.ParentSession = sessionID(bootUUID, 504, 44), 504, ""
	onExecIdent(none, true, csValid)
	if len(identQ) != 0 {
		t.Fatalf("queued %d more", len(identQ))
	}
	// The parent exec'd since the fork: its pid has a claim of a later
	// incarnation, which is not replaced.
	identMu.Lock()
	identByPID[500] = identClaim{session: sessionID(bootUUID, 500, 45), pidversion: 45, uid: testUID, emitted: true}
	identMu.Unlock()
	late := child
	late.Session, late.PID = sessionID(bootUUID, 505, 46), 505
	onExecIdent(late, true, csValid)
	identMu.Lock()
	c := identByPID[500]
	identMu.Unlock()
	if len(identQ) != 0 || c.pidversion != 45 {
		t.Fatalf("queued %d, claim %+v", len(identQ), c)
	}
	_, _ = drainLines(t)

	// The worker's lookup of the queued parent emits it with its own parent
	// (live, started before it), which is queued in turn.
	identMu.Lock()
	identByPID[500] = identClaim{session: parent, pidversion: 40}
	identMu.Unlock()
	resolve := func(int32) (runningProc, bool) {
		return runningProc{pidversion: 40, euid: testUID, ppid: 400, path: "/bin/zsh", ppidversion: 9, parentOK: true}, true
	}
	p, ok := identLookup(r, resolve)
	if !ok || p.Session != parent || p.ParentSession != sessionID(bootUUID, 400, 9) || p.UID != testUID {
		t.Fatalf("parent row %+v %v", p, ok)
	}
	identEmit(p)
	if len(identQ) != 1 {
		t.Fatalf("grandparent not queued (%d)", len(identQ))
	}
	if g := <-identQ; g.pid != 400 || g.pidversion != 9 {
		t.Fatalf("grandparent req %+v", g)
	}
	identMu.Lock()
	c = identByPID[500]
	identMu.Unlock()
	if !c.emitted || c.uid != testUID {
		t.Fatalf("parent claim %+v", c)
	}
	// A parent of a user without a layer is looked up once and dropped; its
	// claim stays and stops further lookups.
	if _, ok := identLookup(identReq{session: "b:400:9", pid: 400, pidversion: 9}, func(int32) (runningProc, bool) {
		return runningProc{pidversion: 9, euid: 0}, true
	}); ok {
		t.Fatal("root parent emitted")
	}
}

// First-sight rows: the frame's parent (parent_audit_token) wins; else the
// live parent when it started before the process; else none.
func TestIdentLookupParent(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	live := runningProc{pidversion: 12, euid: testUID, ppid: 77, path: "/bin/sh", ppidversion: 5, parentOK: true}
	resolve := func(int32) (runningProc, bool) { return live, true }

	p, ok := identLookup(identReq{session: "b:600:12", pid: 600, pidversion: 12, uid: testUID, ppid: 70, ppidversion: 3}, resolve)
	if !ok || p.ParentSession != sessionID(bootUUID, 70, 3) || p.PPID != 70 {
		t.Fatalf("frame parent: %+v", p)
	}
	p, _ = identLookup(identReq{session: "b:600:12", pid: 600, pidversion: 12, uid: testUID}, resolve)
	if p.ParentSession != sessionID(bootUUID, 77, 5) || p.PPID != 77 {
		t.Fatalf("live parent: %+v", p)
	}
	// The pid's current process started after this one: not the parent.
	live.parentOK = false
	p, _ = identLookup(identReq{session: "b:600:12", pid: 600, pidversion: 12, uid: testUID}, resolve)
	if p.ParentSession != "" || p.PPID != 77 {
		t.Fatalf("reused pid as parent: %+v", p)
	}
	// Half a hint (message version < 4): the live parent.
	live.parentOK = true
	p, _ = identLookup(identReq{session: "b:600:12", pid: 600, pidversion: 12, uid: testUID, ppid: 70}, resolve)
	if p.ParentSession != sessionID(bootUUID, 77, 5) {
		t.Fatalf("ppid without pidversion: %+v", p)
	}
}

// The fs hot path hands the frame's parent to the first-sight request.
func TestFirstSightCarriesFrameParent(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	treeMu.Lock()
	tree[610] = procInfo{identity: editorID, pidversion: 5, uid: testUID, local: "default"}
	treeMu.Unlock()
	onFsEvent(610, "write", "/Users/dev/f", "", "", false, 2000, 5, testUID, 609, 4)
	if len(identQ) != 1 {
		t.Fatalf("queued %d", len(identQ))
	}
	if r := <-identQ; r.ppid != 609 || r.ppidversion != 4 {
		t.Fatalf("req %+v", r)
	}
}

// A late frame of the image before an exec (another ES
// client's queue) must not replace the exec row's claim, or the new
// image's exit record is lost.
func TestLateOldIncarnationKeepsClaim(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	newer := sessionID(bootUUID, 720, 21)
	onExecIdent(procinfo.Info{Session: newer, TS: 100, PID: 720, UID: testUID, Path: "/usr/bin/git"}, true, csValid)
	_, _ = drainLines(t)
	identFirstSight(sessionID(bootUUID, 720, 20), 720, 20, testUID, 101) // the old image, late
	if len(identQ) != 0 {
		t.Fatalf("old incarnation queued a lookup")
	}
	identEnd(720, 21, 300)
	procs, _ := drainLines(t)
	if len(procs) != 1 || !reflect.DeepEqual(procs[0], procinfo.Exit(newer, testUID, 720, 300)) {
		t.Fatalf("exit: %+v", procs)
	}
}

// Exits: an emitted session ends with a record at the exit's time; an exec
// ends the previous image's session at the exec's time; an unknown pid, a
// claim whose identity never went out, and another incarnation give none.
func TestIdentEndRecords(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	resetIdent(t)
	first := sessionID(bootUUID, 700, 10)
	onExecIdent(procinfo.Info{Session: first, TS: 100, PID: 700, UID: testUID, Path: "/bin/sh"}, true, csValid)
	_, _ = drainLines(t)

	// exec: the C side ends the old image, then emits the new one.
	identEnd(700, 10, 200)
	second := sessionID(bootUUID, 700, 11)
	onExecIdent(procinfo.Info{Session: second, TS: 200, PID: 700, UID: testUID, Path: "/usr/bin/git"}, true, csValid)
	procs, _ := drainLines(t)
	if len(procs) != 2 || !reflect.DeepEqual(procs[0], procinfo.Exit(first, testUID, 700, 200)) ||
		procs[1].Session != second || procs[1].Ended != 0 {
		t.Fatalf("exec: %+v", procs)
	}
	// exit of the new image.
	identEnd(700, 11, 300)
	procs, _ = drainLines(t)
	if len(procs) != 1 || !reflect.DeepEqual(procs[0], procinfo.Exit(second, testUID, 700, 300)) {
		t.Fatalf("exit: %+v", procs)
	}
	// Once only, and never for a pid without a claim.
	identEnd(700, 11, 301)
	identEnd(701, 1, 302)
	if procs, _ := drainLines(t); len(procs) != 0 {
		t.Fatalf("extra records %+v", procs)
	}

	// Queued but not emitted (the process exited before the lookup).
	identFirstSight(sessionID(bootUUID, 702, 3), 702, 3, testUID, 400)
	<-identQ
	identEnd(702, 3, 401)
	// Claimed for another incarnation (a missed exit): no record, claim gone.
	onExecIdent(procinfo.Info{Session: sessionID(bootUUID, 703, 5), PID: 703, UID: testUID}, true, csValid)
	_, _ = drainLines(t)
	identEnd(703, 6, 402)
	identMu.Lock()
	_, kept := identByPID[703]
	identMu.Unlock()
	if procs, _ := drainLines(t); len(procs) != 0 || kept {
		t.Fatalf("records %+v, claim kept %v", procs, kept)
	}

	// A seeded frame session (pidversion 0) ends on any incarnation, under
	// its own session string; the record carries the identity's uid.
	s0 := sessionID(bootUUID, 704, 0)
	identFirstSight(s0, 704, 0, testUID, 500)
	r := <-identQ
	p, ok := identLookup(r, func(int32) (runningProc, bool) { return runningProc{pidversion: 9, euid: testUID}, true })
	if !ok {
		t.Fatal("lookup")
	}
	identEmit(p)
	_, _ = drainLines(t)
	identEnd(704, 9, 501)
	if procs, _ := drainLines(t); len(procs) != 1 || !reflect.DeepEqual(procs[0], procinfo.Exit(s0, testUID, 704, 501)) {
		t.Fatalf("seeded: %+v", procs)
	}

	// The record's wire shape: only session, uid, pid and ended carry values.
	line, _ := json.Marshal(procLine{Kind: procLineKind, Proc: procinfo.Exit(s0, testUID, 704, 501)})
	want := `{"kind":"proc","proc":{"session":"` + s0 + `","ts":0,"pid":704,"uid":501,"path":"","signature":"","ended":501}}`
	if string(line) != want {
		t.Fatalf("wire %s", line)
	}
}

// Live: this test process's parent (the go tool) started before it, so the
// first-sight lookup names its current incarnation.
func TestIdentResolveParentLive(t *testing.T) {
	rp, ok := identResolve(int32(os.Getpid()))
	if !ok {
		t.Fatal("own process not resolved")
	}
	pp, ok := identResolve(int32(os.Getppid()))
	if !ok {
		t.Skip("parent not resolvable")
	}
	if !rp.parentOK || rp.ppid != int32(os.Getppid()) || rp.ppidversion != pp.pidversion || rp.ppidversion == 0 {
		t.Fatalf("parent ok=%v ppid=%d ppv=%d, parent pidversion %d", rp.parentOK, rp.ppid, rp.ppidversion, pp.pidversion)
	}
}
