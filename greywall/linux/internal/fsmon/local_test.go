package fsmon

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// localMon is newMon for testHome.
func localMon(t *testing.T, layerJSON string) (*Monitor, *recSink) {
	t.Helper()
	return newMon(t, layerJSON, testHome)
}

var vimID = engine.Identity{Path: "/usr/bin/vim", CDHash: "v"}

// The default profile tracks a process no user profile owns; its
// changes are reported for the user, its read-only opens are not.
// Another user without a layer is not tracked.
func TestLocalLayerTracksUnmatchedProcess(t *testing.T) {
	m, sink := localMon(t, "")
	m.OnExec(100, vimID, 1, testUID)
	m.OnExec(200, vimID, 1, testUID+1)
	if !m.Tracked(100) || m.Tracked(200) {
		t.Fatal("tracking")
	}
	m.OnFsEvent(100, "write", "/home/dev/notes.txt", "", "", false, 1000)
	m.OnFsEvent(100, "open", "/home/dev/notes.txt", "", "read", false, 1001)
	m.OnFsEvent(100, "open", "/etc/hosts", "", "", false, 1002) // FAN_OPEN: no access
	m.OnFsEvent(200, "write", "/home/other/x", "", "", false, 1003)
	frames := sink.drain()
	if len(frames) != 1 {
		t.Fatalf("frames %+v", frames)
	}
	f := frames[0]
	if f.Local == nil || f.Local.Profile != profile.DefaultID || f.Local.UID != testUID || f.Local.Result != "" || f.Payload.Result != engine.ResultObserve {
		t.Fatalf("frame %+v local %+v", f, f.Local)
	}
}

// Without a layer source no process is tracked and nothing is reported.
func TestNoLocalLayerTracksNothing(t *testing.T) {
	sink := &recSink{}
	m := New(sink, nil)
	m.OnExec(100, vimID, 1, testUID)
	m.OnFsEvent(100, "write", "/home/dev/repo/main.go", "", "", false, 1000)
	if m.Tracked(100) {
		t.Fatal("process tracked")
	}
	if frames := sink.drain(); len(frames) != 0 || m.Stats().Untracked != 1 {
		t.Fatalf("frames %+v stats %+v", frames, m.Stats())
	}
}

// A local fs rule's deny is reported as deny_unenforceable (a notification
// comes after the fact), with the rule reference; the payload's result stays
// observe.
func TestLocalFsRuleReported(t *testing.T) {
	m, sink := localMon(t, `{"version":1,"profiles":[
		{"id":"ed","rules":[{"path":"/usr/bin/vim"}],"fs_enforcement_mode":"enforce",
		 "fs_rules":[{"action":"deny","paths":["~/secrets/**"],"ops":["write"]}]}]}`)
	m.OnExec(100, vimID, 1, testUID)
	m.OnFsEvent(100, "write", "/home/dev/secrets/a", "", "", false, 1000)
	frames := sink.drain()
	if len(frames) != 1 {
		t.Fatalf("frames %+v", frames)
	}
	l := frames[0].Local
	if l == nil || l.Profile != "ed" || l.Result != engine.ResultDenyUnenforceable || l.Rule != "local:ed/fs/0" || frames[0].Payload.Result != engine.ResultObserve {
		t.Fatalf("local %+v payload %+v", l, frames[0].Payload)
	}
}

// A child of a profile's process that execs an unowned image keeps the
// parent's profile; one the layer owns gets its own.
func TestLocalProfileFollowsDescendants(t *testing.T) {
	m, _ := localMon(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[
		{"id":"ed","rules":[{"path":"/usr/bin/vim"}]}]}`)
	m.OnExec(100, vimID, 1, testUID)
	m.OnFork(101, 100, 2, testUID)
	m.OnExec(101, engine.Identity{Path: "/bin/sh"}, 2, testUID)
	m.treeMu.Lock()
	pi, ok := m.tree[101]
	m.treeMu.Unlock()
	if !ok || pi.local != "ed" {
		t.Fatalf("child %+v %v", pi, ok)
	}
	// With the default profile off, an unrelated unowned process is not tracked.
	m.OnExec(300, engine.Identity{Path: "/bin/sh"}, 1, testUID)
	if m.Tracked(300) {
		t.Fatal("unowned process tracked")
	}
}

// Open events are subscribed only while a layer reports reads.
func TestWantsOpen(t *testing.T) {
	m := New(&recSink{}, nil)
	if m.wantsOpen() {
		t.Fatal("no local source: off")
	}
	reads := false
	m.SetLocalLayers(func(uint32) *profile.Layer { return nil }, func() bool { return reads })
	if m.wantsOpen() {
		t.Fatal("no reads: off")
	}
	reads = true
	if !m.wantsOpen() {
		t.Fatal("a profile reports reads: on")
	}
	m.SetLocalLayers(func(uint32) *profile.Layer { return nil }, nil)
	if m.wantsOpen() {
		t.Fatal("no reads source: off")
	}
}

// A user's process that switches to a uid without a layer (sudo to root) leaves the tree, so root's file
// events never go to the user's store.
func TestLocalOnlyUIDChange(t *testing.T) {
	m := New(&recSink{}, nil)
	l, err := profile.Compile(nil, profile.Options{Home: testHome})
	if err != nil {
		t.Fatal(err)
	}
	m.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == testUID {
			return l
		}
		return nil
	}, func() bool { return false })
	m.OnExec(100, vimID, 1, testUID)
	if !m.Tracked(100) {
		t.Fatal("not tracked")
	}
	m.OnExec(100, engine.Identity{Path: "/usr/bin/sudo"}, 1, 0) // same process, now root
	if m.Tracked(100) {
		t.Fatal("still tracked as the user after switching to root")
	}
}

// File rules in capture.
const rulesLayerLinux = `{"version":1,
	"profiles":[{"id":"ed","rules":[{"path":"/usr/bin/vim"}],"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/secret"],"ops":["write"]}]}],
	"all_programs":{"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"],"except":[{"path":"/usr/bin/ssh"}]},
		            {"action":"deny","paths":["/**/.env"],"ops":["write"]}]}}`

// A child that execs an image no user profile owns keeps its parent's
// profile with the default profile on: the parent's rules and scope reach
// it.
func TestLocalChildKeepsProfileDefaultOn(t *testing.T) {
	m, sink := localMon(t, rulesLayerLinux)
	m.OnExec(100, vimID, 1, testUID)
	m.OnFork(101, 100, 2, testUID)
	sh := engine.Identity{Path: "/bin/sh"}
	m.OnExec(101, sh, 2, testUID)
	m.treeMu.Lock()
	pi := m.tree[101]
	m.treeMu.Unlock()
	if pi.local != "ed" || pi.localID != vimID || pi.self != sh {
		t.Fatalf("child %+v", pi)
	}
	m.OnFsEvent(101, "write", testHome+"/secret/a", "", "", false, 1000)
	f := sink.drain()
	if len(f) != 1 || f[0].Local == nil || f[0].Local.Profile != "ed" || f[0].Local.Rule != "local:ed/fs/0" ||
		f[0].Local.Result != engine.ResultDenyUnenforceable {
		t.Fatalf("child rule %+v", f)
	}
	// An unrelated process: the default profile.
	m.OnExec(200, sh, 1, testUID)
	m.treeMu.Lock()
	pi = m.tree[200]
	m.treeMu.Unlock()
	if pi.local != profile.DefaultID {
		t.Fatalf("unrelated %+v", pi)
	}
}

// except matches the process's own identity; the all-programs chain's
// Block runs as Watch on Linux (would_deny, rule local:all/fs/n).
func TestLocalAllChainLinux(t *testing.T) {
	m, sink := localMon(t, rulesLayerLinux)
	m.OnExec(100, vimID, 1, testUID)
	ssh := engine.Identity{Path: "/usr/bin/ssh"}
	m.OnFork(101, 100, 2, testUID)
	m.OnExec(101, ssh, 2, testUID)
	m.OnFork(102, 100, 3, testUID)
	m.OnExec(102, engine.Identity{Path: "/bin/cat"}, 3, testUID)
	key := testHome + "/.ssh/id_ed25519"
	m.OnFsEvent(101, "open", key, "", "read", false, 1000)
	m.OnFsEvent(102, "open", key, "", "read", false, 1001)
	m.OnFsEvent(102, "write", testHome+"/src/.env", "", "", false, 1002)
	fr := sink.drain()
	var results []string
	for _, f := range fr {
		if f.Local == nil {
			t.Fatalf("untagged %+v", f)
		}
		results = append(results, f.Local.Result+" "+f.Local.Rule)
	}
	// ssh's read is a sensitive read (reported, no rule); cat's is refused
	// in Watch; the .env write too.
	want := []string{" ", engine.ResultWouldDeny + " local:all/fs/0", engine.ResultWouldDeny + " local:all/fs/1"}
	if len(results) != len(want) {
		t.Fatalf("results %q", results)
	}
	for i := range want {
		if results[i] != want[i] {
			t.Fatalf("results %q, want %q", results, want)
		}
	}
}

// A hard link of a read-denied file counts as a read of it.
func TestLocalLinkSourceIsARead(t *testing.T) {
	m, _ := localMon(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"]}]}}`)
	l := m.localLayer(testUID)
	key := testHome + "/.ssh/id_ed25519"
	if d := localFsRule(l, profile.DefaultID, vimID, key, "/tmp/k", "link", ""); d.Result != engine.ResultWouldDeny || d.Ref("") != "local:all/fs/0" {
		t.Fatalf("link of a key: %+v", d)
	}
	if d := localFsRule(l, profile.DefaultID, vimID, testHome+"/notes", "/tmp/k", "link", ""); d.Result != engine.ResultObserve {
		t.Fatalf("link of another file: %+v", d)
	}
}

// A user profile added while its program runs reaches its
// running children at the next seed, parent first, also for a child the
// default profile tracked; a process never moves to the default profile.
func TestSeedInheritUserProfileLinux(t *testing.T) {
	agent := engine.Identity{Path: "/usr/bin/agent"}
	sh := engine.Identity{Path: "/bin/sh"}
	cat := engine.Identity{Path: "/bin/cat"}
	var l *profile.Layer
	m, _ := localMon(t, "")
	m.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == testUID {
			return l
		}
		return nil
	}, func() bool { return false })
	compile := func(src string) {
		f, err := profile.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if l, err = profile.Compile(f, profile.Options{Home: testHome}); err != nil {
			t.Fatal(err)
		}
	}
	compile(`{"version":1}`)
	m.OnExec(100, agent, 1, testUID)
	m.OnFork(101, 100, 2, testUID)
	m.OnExec(101, sh, 2, testUID)
	m.OnFork(102, 101, 3, testUID)
	m.OnExec(102, cat, 3, testUID)
	m.OnExec(200, vimID, 4, testUID)
	compile(`{"version":1,"profiles":[{"id":"agent","rules":[{"path":"/usr/bin/agent"}]}]}`)
	rows := []seedRow{
		{pid: 102, ppid: 101, start: 3, uid: testUID, id: cat},
		{pid: 200, ppid: 1, start: 4, uid: testUID, id: vimID},
		{pid: 101, ppid: 100, start: 2, uid: testUID, id: sh},
		{pid: 100, ppid: 1, start: 1, uid: testUID, id: agent},
	}
	for _, r := range rows { // the seed's own decision
		m.OnExec(r.pid, r.id, r.start, r.uid)
	}
	m.seedInherit(rows)
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	for _, pid := range []int32{100, 101, 102} {
		if pi := m.tree[pid]; pi.local != "agent" || pi.localID != agent {
			t.Fatalf("pid %d: %+v", pid, pi)
		}
	}
	if m.tree[200].local != profile.DefaultID {
		t.Fatalf("unrelated: %+v", m.tree[200])
	}
}

// parentFirst puts every process after its parent and survives a loop.
func TestParentFirstLinux(t *testing.T) {
	rows := []seedRow{{pid: 4, ppid: 3}, {pid: 3, ppid: 2}, {pid: 9, ppid: 1}, {pid: 2, ppid: 1}, {pid: 7, ppid: 8}, {pid: 8, ppid: 7}}
	pos := map[int32]int{}
	for i, r := range parentFirst(rows) {
		pos[r.pid] = i
	}
	if len(pos) != len(rows) || pos[2] > pos[3] || pos[3] > pos[4] {
		t.Fatalf("order %v", pos)
	}
}

// seedInherit never overwrites a newer process that took the
// pid after the walk (its entry came from a live event), nor brings back
// one that exited; an entry of an older process with that pid is replaced.
func TestSeedInheritPidReuseLinux(t *testing.T) {
	agent := engine.Identity{Path: "/usr/bin/agent"}
	cat := engine.Identity{Path: "/bin/cat"}
	m, _ := localMon(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[{"id":"agent","rules":[{"path":"/usr/bin/agent"}]},
		{"id":"editor","rules":[{"path":"/usr/bin/vim"}]}]}`)
	m.OnExec(100, agent, 1, testUID)
	// pid 101: the walk saw cat (start 2); it exited and pid 101 is now
	// vim (start 9), tracked from a live event.
	m.OnExec(101, vimID, 9, testUID)
	m.treeMu.Lock()
	vim, ok := m.tree[101]
	if !ok || vim.local != "editor" {
		m.treeMu.Unlock()
		t.Fatalf("setup: %+v", vim)
	}
	// pid 102: the walk saw it (start 3); it exited since.
	m.tree[102] = procInfo{identity: cat, self: cat, start: 3, uid: testUID, exitedAt: 5}
	// pid 103: an old entry (start 1) of a process that had pid 103 before.
	m.tree[103] = procInfo{identity: cat, self: cat, start: 1, uid: testUID, local: profile.DefaultID}
	m.treeMu.Unlock()
	m.seedInherit([]seedRow{
		{pid: 100, ppid: 1, start: 1, uid: testUID, id: agent},
		{pid: 101, ppid: 100, start: 2, uid: testUID, id: cat},
		{pid: 102, ppid: 100, start: 3, uid: testUID, id: cat},
		{pid: 103, ppid: 100, start: 4, uid: testUID, id: cat},
	})
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	if got := m.tree[101]; got != vim {
		t.Fatalf("the newer process was overwritten: %+v", got)
	}
	if got := m.tree[102]; got.exitedAt == 0 || got.local != "" {
		t.Fatalf("an exited process came back: %+v", got)
	}
	if got := m.tree[103]; got.start != 4 || got.local != "agent" || got.self != cat {
		t.Fatalf("the old entry was not replaced: %+v", got)
	}
}

// A burst of layer changes runs one walk at a time with at most
// one waiting; a change during a walk asks for one more.
func TestSeedQueueCoalesces(t *testing.T) {
	var (
		mu      sync.Mutex
		q       seedQueue
		runs    atomic.Int32
		started = make(chan struct{}, 8)
		release = make(chan struct{})
	)
	walk := func() {
		runs.Add(1)
		started <- struct{}{}
		<-release
	}
	mu.Lock() // a walk runs (another seedTree caller)
	n := 0
	for range 50 {
		if q.kick(&mu, walk) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d walks waiting", n)
	}
	mu.Unlock()
	<-started
	n = 0
	for range 50 { // during the walk
		if q.kick(&mu, walk) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d more walks", n)
	}
	close(release)
	<-started
	mu.Lock() // both walks are done
	defer mu.Unlock()
	if r := runs.Load(); r != 2 {
		t.Fatalf("%d walks", r)
	}
}

// On Linux: a sensitive read of the eBPF source carries its
// access, and so gets the rules' outcome; while the source runs, fanotify's
// open of a sensitive path (no access) is not reported.
func TestSensitiveReadSource(t *testing.T) {
	m, sink := localMon(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"shadow","fs_presets":["secrets"]}}`)
	m.OnExec(100, claudeID, 1, testUID)
	m.OnExec(200, vimID, 1, testUID)
	key := testHome + "/.ssh/id_test"
	m.onFsEvent(100, "open", key, "", "read", false, 1000, true)
	frames := sink.drain()
	if len(frames) != 1 {
		t.Fatalf("frames %+v", frames)
	}
	f := frames[0]
	if f.Local == nil || !f.Local.Sensitive || f.Local.Profile != profile.DefaultID ||
		f.Local.Result != engine.ResultWouldDeny || f.Payload.Access != "read" || f.Payload.Result != engine.ResultObserve {
		t.Fatalf("sensitive read %+v local %+v", f, f.Local)
	}
	// Before the source runs, fanotify's open is reported.
	m.OnFsEvent(200, "open", key, "", "", false, 2000)
	if frames := sink.drain(); len(frames) != 1 || frames[0].Local == nil || !frames[0].Local.Sensitive {
		t.Fatalf("fanotify open, source off: %+v", frames)
	}
	m.sensOn.Store(true)
	m.OnFsEvent(200, "open", key, "", "", false, 3000)
	m.OnFsEvent(100, "open", key, "", "", false, 4000)
	if frames := sink.drain(); len(frames) != 0 {
		t.Fatalf("fanotify open, source on: %+v", frames)
	}
	// Other opens and changes are unchanged.
	m.OnFsEvent(200, "write", key, "", "", false, 5000)
	if frames := sink.drain(); len(frames) != 1 || frames[0].Local == nil {
		t.Fatalf("write: %+v", frames)
	}
	// A child of vim that runs cat: the read names cat (its own image),
	// not the tree's root.
	m.OnFork(201, 200, 2, testUID)
	m.OnExec(201, engine.Identity{Path: "/usr/bin/cat"}, 2, testUID)
	m.onFsEvent(201, "open", key, "", "read", false, 6000, true)
	if frames := sink.drain(); len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Exe != "/usr/bin/cat" {
		t.Fatalf("child read: %+v", frames)
	}
}
