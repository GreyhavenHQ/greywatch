package main

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A user profile added while its program runs reaches the
// program's running children (parent first, whatever the walk order), and
// an untracked child (default profile off) is tracked; a process never
// moves to the default profile here.
func TestSeedInheritUserProfile(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1}`) // default profile only
	onExec(500, 1, agentImg, 3, testUID, 0)
	onFork(501, 500, 4, testUID, 3)
	onExec(501, 500, shID, 5, testUID, 4)
	onFork(502, 501, 6, testUID, 5)
	onExec(502, 501, catID, 7, testUID, 6)
	other := engine.Identity{Path: "/usr/bin/vi"}
	onExec(600, 1, other, 3, testUID, 0)
	if treeEntry(t, 502).local != profile.DefaultID {
		t.Fatal("setup")
	}
	useLayerJSON(t, `{"version":1,"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}],
		"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/secret"],"ops":["write"]}]}]}`)
	// The walk: child first, the decision without a parent (as the C walk).
	rows := []seedRow{
		{pid: 502, ppid: 501, uid: testUID, id: catID},
		{pid: 600, ppid: 1, uid: testUID, id: other},
		{pid: 501, ppid: 500, uid: testUID, id: shID},
		{pid: 500, ppid: 1, uid: testUID, id: agentImg},
	}
	for _, r := range rows {
		onExec(r.pid, 0, r.id, 0, r.uid, 0)
	}
	if treeEntry(t, 500).local != "agent" || treeEntry(t, 501).local != profile.DefaultID {
		t.Fatal("the walk alone: only the root moves")
	}
	changed := seedInherit(rows)
	for _, pid := range []int32{501, 502} {
		pi := treeEntry(t, pid)
		if pi.local != "agent" || pi.localID != agentImg || !changed[pid] {
			t.Fatalf("pid %d: %+v (changed %v)", pid, pi, changed)
		}
	}
	if _, ok := changed[500]; ok || treeEntry(t, 600).local != profile.DefaultID {
		t.Fatalf("unrelated change: %v %+v", changed, treeEntry(t, 600))
	}
	// The default profile off: an untracked running child is tracked under
	// its parent's profile; a child of a default-profile parent is not.
	useLayerJSON(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}]}]}`)
	treeMu.Lock()
	delete(tree, 503)
	treeMu.Unlock()
	changed = seedInherit([]seedRow{{pid: 503, ppid: 500, uid: testUID, id: catID}, {pid: 601, ppid: 600, uid: testUID, id: catID}})
	if pi := treeEntry(t, 503); pi.local != "agent" || pi.self != catID || pi.identity != agentImg || changed[503] {
		t.Fatalf("untracked child: %+v changed %v", pi, changed)
	}
	treeMu.Lock()
	_, ok := tree[601]
	treeMu.Unlock()
	if ok {
		t.Fatal("a child of a default-profile parent was tracked")
	}
	// Another user's parent: nothing.
	if c := seedInherit([]seedRow{{pid: 504, ppid: 500, uid: testUID + 1, id: catID}}); len(c) != 0 {
		t.Fatalf("other user: %v", c)
	}
}

// seedInherit compares incarnations. A process that took the pid
// (or exec'd) after the walk keeps what its live event decided; a parent
// pid that is another process now gives nothing; an untracked child gets
// the walked incarnation.
func TestSeedInheritPidversion(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}]}]}`)
	vi := engine.Identity{Path: "/usr/bin/vi"}
	onExec(500, 1, agentImg, 3, testUID, 0)
	onExec(510, 1, vi, 9, testUID, 0) // pid 510 now (the walk saw cat, pidversion 4)
	onExec(520, 1, agentImg, 11, testUID, 0)
	changed := seedInherit([]seedRow{
		{pid: 500, ppid: 1, uid: testUID, pidversion: 3, id: agentImg},
		{pid: 510, ppid: 500, uid: testUID, pidversion: 4, id: catID},
		{pid: 511, ppid: 500, uid: testUID, pidversion: 5, id: catID},
		{pid: 520, ppid: 1, uid: testUID, pidversion: 7, id: agentImg}, // pid 520 is another agent now
		{pid: 521, ppid: 520, uid: testUID, pidversion: 8, id: catID},
	})
	if pi := treeEntry(t, 510); pi.local != profile.DefaultID || pi.pidversion != 9 || changed[510] {
		t.Fatalf("a newer process was moved: %+v", pi)
	}
	if pi := treeEntry(t, 511); pi.local != "agent" || pi.pidversion != 5 {
		t.Fatalf("untracked child: %+v", pi)
	}
	treeMu.Lock()
	_, ok := tree[521]
	treeMu.Unlock()
	if ok {
		t.Fatal("a child of a reused parent pid was tracked")
	}
	if !samePidversion(0, 4) || !samePidversion(4, 0) || samePidversion(4, 5) {
		t.Fatal("samePidversion")
	}
}

// parentFirst puts every process after its parent and survives a loop.
func TestParentFirst(t *testing.T) {
	rows := []seedRow{{pid: 4, ppid: 3}, {pid: 3, ppid: 2}, {pid: 9, ppid: 1}, {pid: 2, ppid: 1}, {pid: 7, ppid: 8}, {pid: 8, ppid: 7}}
	pos := map[int32]int{}
	for i, r := range parentFirst(rows) {
		pos[r.pid] = i
	}
	if len(pos) != len(rows) || pos[2] > pos[3] || pos[3] > pos[4] {
		t.Fatalf("order %v", pos)
	}
}
