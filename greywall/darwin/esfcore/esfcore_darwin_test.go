package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// testUID is the acting user in tests; testHome is the home its local layer
// is compiled for (so tests never depend on the machine's real users).
const (
	testUID  = uint32(501)
	testHome = "/Users/dev"
)

// resetMore holds what other test files add to reset.
var resetMore []func()

// localResult is the local layer's outcome on a frame: "observe" when the
// local tag carries no result, "" when the frame has no local tag at all.
func localResult(f endpointwire.FsEventFrame) string {
	if f.Local == nil {
		return ""
	}
	if f.Local.Result == "" {
		return engine.ResultObserve
	}
	return f.Local.Result
}

// isTracked reports whether pid has a tree entry.
func isTracked(pid int32) bool {
	treeMu.Lock()
	defer treeMu.Unlock()
	_, ok := tree[pid]
	return ok
}

// reset clears all capture state so tests don't leak into each other.
func reset(t *testing.T) {
	t.Helper()
	treeMu.Lock()
	tree = map[int32]procInfo{}
	pendingExec = map[int32]procInfo{}
	treeMu.Unlock()
	dedupMu.Lock()
	dedup = make(map[string]int64, 8)
	dedupMu.Unlock()
	authDenyMu.Lock()
	authDeny = make(map[string][]int64, 8)
	authDenyCount = 0
	authDenyMu.Unlock()
	claimMu.Lock()
	claims = map[string][]reportClaim{}
	claimCount = 0
	claimMu.Unlock()
	bufMu.Lock()
	buf = buf[:0]
	bufMu.Unlock()

	for _, f := range resetMore {
		f()
	}
	fsEnforceOn.Store(false)

	for _, c := range []*atomic.Uint64{
		&statSeen, &statUntracked, &statFiltered, &statCoalesced,
		&statEmitted, &statOverflow, &statBadPush,
		&statAuthPanicRecovered, &statEnforcementDropped, &statStaleExec, &statTreeOverflow, &statAdopted,
		&statParentMismatch, &statAuthDenyEcho, &statAuthDenyEchoUnused,
	} {
		c.Store(0)
	}
}

// drainFrames decodes and CLEARS whatever is currently buffered, mirroring
// gwfs_drain_events — so a test can call it repeatedly between onFsEvent calls
// and each result reflects only what was emitted since the previous drain.
func drainFrames(t *testing.T) []endpointwire.FsEventFrame {
	t.Helper()
	bufMu.Lock()
	raw := string(buf)
	buf = buf[:0]
	bufMu.Unlock()
	var out []endpointwire.FsEventFrame
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var f endpointwire.FsEventFrame
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Fatalf("buffered line is not valid JSON (%q): %v", line, err)
		}
		out = append(out, f)
	}
	return out
}

// resetDrainState clears the drain/ack pending-batch state (independent of
// buf, which reset() already clears) — needed because a pending batch
// survives across drains until acked, so each test must start with nothing
// pending.
func resetDrainState(t *testing.T) {
	t.Helper()
	pendingMu.Lock()
	pending = nil
	pendingID = 0
	drainCounter = 0
	pendingMu.Unlock()
}

// testDrain is the decoded shape of a drainBatch() result: the header's
// drain_id plus the parsed NDJSON frames that followed it.
type testDrain struct {
	DrainID uint64
	Frames  []endpointwire.FsEventFrame
}

// drainForTest wraps drainBatch (the cgo-free core of gwfs_drain_events),
// splitting the {drain_id, incarnation} header from the NDJSON frames so a
// test can assert on both.
func drainForTest(t *testing.T) testDrain {
	t.Helper()
	out := drainBatch()
	if out == nil {
		return testDrain{}
	}
	headerLine, rest, ok := bytes.Cut(out, []byte("\n"))
	if !ok {
		t.Fatalf("drained batch missing header/frame separator: %q", out)
	}
	var hdr drainHeader
	if err := json.Unmarshal(headerLine, &hdr); err != nil {
		t.Fatalf("bad drain header %q: %v", headerLine, err)
	}
	var frames []endpointwire.FsEventFrame
	for _, line := range strings.Split(strings.TrimSpace(string(rest)), "\n") {
		if line == "" {
			continue
		}
		var f endpointwire.FsEventFrame
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Fatalf("bad frame %q: %v", line, err)
		}
		frames = append(frames, f)
	}
	return testDrain{DrainID: hdr.DrainID, Frames: frames}
}

// ackForTest wraps ackBatch (the cgo-free core of gwfs_ack_events).
func ackForTest(t *testing.T, id uint64) {
	t.Helper()
	ackBatch(id)
}

// TestDrainAck_RedeliversUntilAcked is the core of the acked-drain contract:
// an un-acked batch is redelivered UNCHANGED (same drain_id, same frames) on
// the next drain, new frames wait behind it rather than joining it, a stale
// ack (wrong id) is a no-op, and acking the right id releases it so the next
// drain picks up what accumulated meanwhile.
func TestDrainAck_RedeliversUntilAcked(t *testing.T) {
	reset(t)
	resetDrainState(t)

	appendFrame([]byte(`{"a":1}`))
	first := drainForTest(t)
	if first.DrainID != 1 {
		t.Fatalf("first drain id = %d, want 1", first.DrainID)
	}
	if len(first.Frames) != 1 {
		t.Fatalf("first drain frames = %d, want 1", len(first.Frames))
	}

	appendFrame([]byte(`{"a":2}`)) // arrives while un-acked
	second := drainForTest(t)
	if second.DrainID != first.DrainID {
		t.Errorf("un-acked batch should redeliver with the same drain_id: got %d, want %d", second.DrainID, first.DrainID)
	}
	if len(second.Frames) != 1 {
		t.Errorf("redelivery must not include new frames yet: got %d, want 1", len(second.Frames))
	}

	// A stale ack (wrong id) must be a no-op: the batch keeps redelivering.
	ackForTest(t, 99)
	third := drainForTest(t)
	if third.DrainID != first.DrainID {
		t.Errorf("stale ack must not release the pending batch: got drain id %d, want %d", third.DrainID, first.DrainID)
	}

	ackForTest(t, first.DrainID)
	fourth := drainForTest(t)
	if fourth.DrainID != 2 {
		t.Fatalf("drain id after ack = %d, want 2", fourth.DrainID)
	}
	if len(fourth.Frames) != 1 {
		t.Fatalf("frames after ack = %d, want 1 (the frame that accumulated while un-acked)", len(fourth.Frames))
	}
}

// The pending (un-acked) batch must never be touched by buffer-overflow
// trimming — only NEW frames accumulating in buf (separately from pending)
// are subject to it, per the at-least-once contract.
func TestDrainAck_PendingBatchSurvivesBufferOverflow(t *testing.T) {
	reset(t)
	resetDrainState(t)

	appendFrame([]byte(`{"a":1}`))
	first := drainForTest(t) // now pending; buf is empty again

	line := []byte(`{"payload":{"path":"` + strings.Repeat("x", 4096) + `"}}`)
	for i := 0; i < (maxBuffer/len(line))+64; i++ {
		appendFrame(line)
	}

	again := drainForTest(t)
	if again.DrainID != first.DrainID || len(again.Frames) != 1 {
		t.Fatalf("pending batch must be untouched by overflow, got id=%d frames=%d", again.DrainID, len(again.Frames))
	}
}

// oneProfile is a layer with one user profile and the default profile off, so
// only the profile's own program (and its children) is tracked. The profile
// reports reads and its fs rules are in Block: its processes are selected on
// the AUTH client, which is what onExec, onFork and onFsEvent return. Its one
// rule is on a path no test touches.
const oneProfile = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"claude-code","name":"Claude Code","rules":[{"signing_id":"com.example.claude"}],
	 "monitor_paths":["/Users/dev/repo"],"exclude_paths":["/Users/dev/repo/node_modules"],
	 "fs_reads":true,"fs_enforcement_mode":"enforce",
	 "fs_rules":[{"action":"deny","paths":["/Users/dev/repo/locked"],"ops":["delete"]}]}
]}`

var claudeID = engine.Identity{SigningID: "com.example.claude", Path: "/usr/local/bin/claude"}

func TestOnExecTracksMatchingProcessOnly(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	onExec(100, 0, claudeID, 7, testUID, 0)
	onExec(200, 0, engine.Identity{SigningID: "com.other.tool"}, 1, testUID, 0)

	treeMu.Lock()
	defer treeMu.Unlock()
	pi, ok := tree[100]
	if !ok {
		t.Fatal("a process that a profile owns should be tracked")
	}
	if pi.local != "claude-code" || pi.localID != claudeID || pi.self != claudeID || pi.identity != claudeID || pi.pidversion != 7 {
		t.Errorf("tracked wrong metadata: %+v", pi)
	}
	if _, ok := tree[200]; ok {
		t.Error("a non-matching process must not be tracked")
	}
}

// A tracked process that execs an image no user profile owns STAYS tracked
// under the same ancestor profile — otherwise `claude-code` spawning
// `cat`/`sh` would untrack the subprocess and both enforcement
// (authOpenFlags/authFsAllow) and capture would silently stop applying to it.
// Only pidversion/uid (the per-incarnation fields) and the process's own
// image are refreshed; the profile and the root's identity are kept. See
func TestOnExecInheritsTrackingAcrossNonMatchingExec(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	onExec(100, 0, claudeID, 1, testUID, 0)
	tracked := onExec(100, 0, engine.Identity{SigningID: "com.apple.sh"}, 2, testUID, 0)
	if !tracked {
		t.Fatal("execing a non-matching image should keep an already-tracked pid tracked")
	}

	treeMu.Lock()
	pi, ok := tree[100]
	treeMu.Unlock()
	if !ok {
		t.Fatal("execing a non-matching image must not drop an already-tracked pid")
	}
	if pi.local != "claude-code" {
		t.Errorf("profile should stay the ancestor's: got %q, want claude-code", pi.local)
	}
	if pi.localID != claudeID {
		t.Errorf("the profile's owner should stay the ancestor's identity: %+v", pi.localID)
	}
	if pi.self != (engine.Identity{SigningID: "com.apple.sh"}) {
		t.Errorf("self should be the new image: %+v", pi.self)
	}
	if pi.identity != claudeID {
		t.Errorf("identity should stay the ancestor's original identity: %+v", pi.identity)
	}
	if pi.pidversion != 2 {
		t.Errorf("pidversion should be refreshed to the new exec's: got %d, want 2", pi.pidversion)
	}
}

// A forked child of a tracked process that execs a non-matching image
// (claude-code → fork → exec cat) stays tracked under the ANCESTOR's profile,
// and a deny rule of that profile still applies to it: authOpenFlags strips
// flags and emits a deny frame attributed to the ancestor's profile — the
// exact bypass that descendant tracking exists to close.
func TestOnExecChildInheritsAncestorEnforcement(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenySSHLayer) // deny write on /home/u/.ssh, enforce mode
	onExec(42, 0, agentID, 1, testUID, 0)

	onFork(43, 42, 1, testUID, 0)
	tracked := onExec(43, 42, engine.Identity{SigningID: "com.apple.cat"}, 2, testUID, 0)
	if !tracked {
		t.Fatal("a tracked child execing a non-matching image should stay tracked")
	}

	treeMu.Lock()
	pi, ok := tree[43]
	treeMu.Unlock()
	if !ok || pi.local != "agent" {
		t.Fatalf("child should be tracked under the ancestor's profile, got %+v (ok=%v)", pi, ok)
	}

	const fwrite = 0x2
	got := authOpenFlags(43, 0, testUID, "/home/u/.ssh/id_rsa", fwrite, 1_757_000_400_000)
	if got != 0 {
		t.Fatalf("authOpenFlags on the descendant = %#x, want 0 (write stripped)", got)
	}
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 deny frame for the descendant's blocked write, got %d", len(frames))
	}
	if localResult(frames[0]) != engine.ResultDeny {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDeny)
	}
	if frames[0].Local.Profile != "agent" || frames[0].Local.Rule != "local:agent/fs/0" {
		t.Errorf("deny frame tag = %+v, want the ancestor's profile %q and its rule", frames[0].Local, "agent")
	}
}

// The capture half of the feature (the AUTH/deny half is covered by
// TestOnExecChildInheritsAncestorEnforcement above): a descendant's routine
// NOTIFY fs access (onFsEvent, not an enforcement decision) must be captured
// and attributed to the ANCESTOR's profile and identity, not dropped as
// untracked and not attributed to the image it runs.
func TestOnFsEventCapturesDescendantUnderAncestorProfile(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile) // claude-code, monitor_paths /Users/dev/repo
	onExec(100, 0, claudeID, 1, testUID, 0)

	onFork(101, 100, 1, testUID, 0)
	tracked := onExec(101, 100, engine.Identity{SigningID: "com.apple.cat"}, 2, testUID, 0)
	if !tracked {
		t.Fatal("a forked+exec'd descendant should stay tracked")
	}

	onFsEvent(101, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 captured frame for the descendant's access, got %d", len(frames))
	}
	if localResult(frames[0]) != "observe" {
		t.Errorf("result = %q, want observe", localResult(frames[0]))
	}
	if frames[0].Local.Profile != "claude-code" || frames[0].Local.Exe != claudeID.SigningID {
		t.Errorf("captured frame tag = %+v, want the ancestor's profile %q and identity", frames[0].Local, "claude-code")
	}
}

// An untracked pid execing an image no profile owns, whose parent is ALSO
// untracked, stays untracked — only a tracked program's own subtree
// inherits, never a global "any exec is now tracked" rule (the default
// profile is off in this layer).
func TestOnExecUnrelatedProcessStaysUntracked(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	tracked := onExec(500, 499, engine.Identity{SigningID: "com.other.tool"}, 1, testUID, 0)
	if tracked {
		t.Error("an untracked pid with an untracked parent must stay untracked")
	}
	treeMu.Lock()
	_, ok := tree[500]
	treeMu.Unlock()
	if ok {
		t.Error("an unrelated process must not appear in the tree")
	}
}

// ppid-inherit: onFork isn't always observed before onExec (e.g. posix_spawn
// can race the ES subscription). When pid itself isn't tracked but its ppid
// is, onExec inherits the parent's tracking exactly as onFork would have.
func TestOnExecInheritsFromTrackedParentWhenForkWasMissed(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	// No onFork(101, 100, ...) call — simulates the race.
	tracked := onExec(101, 100, engine.Identity{SigningID: "com.apple.sh"}, 3, testUID, 0)
	if !tracked {
		t.Fatal("a pid whose ppid is tracked should inherit tracking on exec")
	}
	treeMu.Lock()
	pi, ok := tree[101]
	treeMu.Unlock()
	if !ok {
		t.Fatal("ppid-inherit should insert the pid into the tree")
	}
	if pi.local != "claude-code" {
		t.Errorf("profile should be inherited from the tracked parent: got %q", pi.local)
	}
	if pi.pidversion != 3 {
		t.Errorf("pidversion = %d, want 3", pi.pidversion)
	}
}

// Growth bound: once the tree holds maxTree entries, a FURTHER ppid-inherit
// insert (onExec) or fork insert (onFork) is skipped and counted in
// statTreeOverflow rather than growing the tree unboundedly. A top-level
// insert (a fresh exec of an image a profile owns) is bounded the same way;
// an exec of a pid that is tracked already is not an insert and goes through.
func TestOnExecAndOnForkRespectTreeGrowthBound(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	treeMu.Lock()
	for len(tree) < maxTree {
		tree[int32(1000+len(tree))] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, uid: testUID}
	}
	treeMu.Unlock()

	// Further ppid-inherit insert is skipped once the tree is at the bound.
	tracked := onExec(99999, 100, engine.Identity{SigningID: "com.apple.sh"}, 9, testUID, 0)
	if tracked {
		t.Error("a ppid-inherit insert past maxTree should be skipped (return false)")
	}
	treeMu.Lock()
	_, inserted := tree[99999]
	treeMu.Unlock()
	if inserted {
		t.Error("a ppid-inherit insert past maxTree must not grow the tree")
	}
	if statTreeOverflow.Load() != 1 {
		t.Errorf("statTreeOverflow = %d, want 1", statTreeOverflow.Load())
	}

	// onFork's child insert is bounded the same way.
	forkTracked := onFork(99998, 100, 1, testUID, 0)
	if forkTracked {
		t.Error("a fork insert past maxTree should be skipped (return false)")
	}
	if statTreeOverflow.Load() != 2 {
		t.Errorf("statTreeOverflow = %d, want 2 after the fork overflow too", statTreeOverflow.Load())
	}

	// A top-level insert is bounded too.
	if onExec(77777, 0, claudeID, 1, testUID, 0) {
		t.Error("a top-level insert past maxTree should be skipped (return false)")
	}
	if isTracked(77777) {
		t.Error("a top-level insert past maxTree must not grow the tree")
	}
	if statTreeOverflow.Load() != 3 {
		t.Errorf("statTreeOverflow = %d, want 3 after the top-level overflow too", statTreeOverflow.Load())
	}

	// An exec of a tracked pid does not grow the tree: never bounded.
	if !onExec(100, 0, engine.Identity{SigningID: "com.apple.sh"}, 2, testUID, 0) {
		t.Error("an exec of a tracked pid must succeed at the tree bound")
	}
	if statTreeOverflow.Load() != 3 {
		t.Errorf("statTreeOverflow = %d, want 3: an exec of a tracked pid is not an overflow", statTreeOverflow.Load())
	}
}

// The accepting-side boundary: an inherited insert (onExec's ppid branch) at
// exactly len(tree) == maxTree-1 (i.e. this insert brings the tree TO
// maxTree, not past it) must still succeed — the bound only rejects inserts
// that would grow the tree BEYOND maxTree, never the one that reaches it
// exactly.
func TestOnExecInheritedInsertSucceedsAtTreeBoundBoundary(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	treeMu.Lock()
	for len(tree) < maxTree-1 {
		tree[int32(1000+len(tree))] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, uid: testUID}
	}
	treeMu.Unlock()

	tracked := onExec(88888, 100, engine.Identity{SigningID: "com.apple.sh"}, 9, testUID, 0)
	if !tracked {
		t.Fatal("an inherited insert that brings the tree exactly to maxTree should succeed")
	}
	treeMu.Lock()
	_, inserted := tree[88888]
	size := len(tree)
	treeMu.Unlock()
	if !inserted {
		t.Error("the accepted insert must actually be present in the tree")
	}
	if size != maxTree {
		t.Errorf("tree size after the accepted insert = %d, want exactly %d", size, maxTree)
	}
	if statTreeOverflow.Load() != 0 {
		t.Errorf("statTreeOverflow = %d, want 0 (this insert must not be counted as overflow)", statTreeOverflow.Load())
	}
}

// A grandchild of a tracked program — fork of an already-inherited descendant —
// still resolves to the ORIGINAL ancestor's profile (onExec's inherit branch
// keeps the ancestor's while no user profile owns the new image). This
// exercises the fork half of a multi-generation subtree (claude-code -> sh ->
// another fork), matching what a real shell pipeline looks like.
func TestOnForkOfInheritedDescendantKeepsAncestorProfile(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0) // claude-code, top-level

	onFork(101, 100, 1, testUID, 0)                                             // child fork
	onExec(101, 100, engine.Identity{SigningID: "com.apple.sh"}, 2, testUID, 0) // exec sh (no profile of its own, inherits)
	tracked := onFork(102, 101, 1, testUID, 0)                                  // grandchild fork of the inherited sh
	if !tracked {
		t.Fatal("a fork of an already-inherited descendant should be tracked")
	}

	treeMu.Lock()
	grandchild, ok := tree[102]
	treeMu.Unlock()
	if !ok {
		t.Fatal("the grandchild must be present in the tree")
	}
	if grandchild.local != "claude-code" {
		t.Errorf("grandchild profile = %q, want the original ancestor's %q", grandchild.local, "claude-code")
	}
}

// pid-reuse self-heal: removing
// the exec-out delete removed the only self-heal for a stale tree[pid] after
// a missed EXIT. onFork must delete any leftover tree[pid] entry when the
// PARENT is untracked — a fork always gives the child pid a fresh start, so
// a recycled pid must not inherit enforcement/attribution meant for a
// process that's actually dead.
func TestOnForkFromUntrackedParentHealsStaleEntry(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	// Simulate a stale leftover entry for pid 200 (as if a previous process
	// with that pid was tracked and its EXIT was missed).
	treeMu.Lock()
	tree[200] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 1, uid: testUID}
	treeMu.Unlock()

	// The recycled pid 200 is now forked from an UNTRACKED parent (299).
	tracked := onFork(200, 299, 5, testUID, 0)
	if tracked {
		t.Error("a fork from an untracked parent must not be tracked")
	}
	treeMu.Lock()
	_, stillPresent := tree[200]
	treeMu.Unlock()
	if stillPresent {
		t.Error("onFork must delete the stale tree[pid] entry when the parent is untracked, not leave it")
	}
}

func TestOnForkInheritsAndOnExitPrunes(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	onFork(101, 100, 42, testUID, 0)
	treeMu.Lock()
	child, ok := tree[101]
	treeMu.Unlock()
	if !ok {
		t.Fatal("a child of a monitored process should be monitored")
	}
	if child.local != "claude-code" {
		t.Errorf("child should inherit the parent's profile: %+v", child)
	}
	if child.pidversion != 42 {
		t.Errorf("child should carry its OWN pidversion, got %d", child.pidversion)
	}

	// A fork from an unmonitored parent stays unmonitored.
	onFork(300, 299, 1, testUID, 0)
	treeMu.Lock()
	_, tracked := tree[300]
	treeMu.Unlock()
	if tracked {
		t.Error("a child of an unmonitored parent must not be tracked")
	}

	onExit(101)
	treeMu.Lock()
	_, ok = tree[101]
	treeMu.Unlock()
	if ok {
		t.Error("exit should prune the pid")
	}
}

func TestOnFsEventDropsUntrackedProcess(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	onFsEvent(999, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 0, testUID, 0, 0)

	if got := drainFrames(t); len(got) != 0 {
		t.Fatalf("an untracked pid must emit nothing, got %d frame(s)", len(got))
	}
	if statUntracked.Load() != 1 {
		t.Errorf("untracked counter = %d, want 1", statUntracked.Load())
	}
}

func TestOnFsEventAppliesPathFilter(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	// Inside monitor_paths → emitted.
	onFsEvent(100, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 0, testUID, 0, 0)
	// Excluded subtree wins over the allowlist → dropped.
	onFsEvent(100, "open", "/Users/dev/repo/node_modules/x/index.js", "", "read", false, 1000, 0, testUID, 0, 0)
	// Outside monitor_paths entirely → dropped.
	onFsEvent(100, "open", "/Users/dev/secrets.txt", "", "read", false, 1000, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want exactly the in-scope access, got %d: %+v", len(frames), frames)
	}
	if frames[0].Payload.Path != "/Users/dev/repo/main.go" {
		t.Errorf("wrong path emitted: %q", frames[0].Payload.Path)
	}
	if statFiltered.Load() != 2 {
		t.Errorf("filtered counter = %d, want 2", statFiltered.Load())
	}
}

// Home-relative monitor and exclude paths of a profile ("~/" and "$HOME/")
// are scoped to the home the layer was compiled for.
func TestOnFsEventHomeRelativeScope(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[
		{"id":"claude-code","name":"Claude Code","rules":[{"signing_id":"com.example.claude"}],
		 "monitor_paths":["~/notes","$HOME/src","/etc"],
		 "exclude_paths":["~/src/node_modules"],"fs_reads":true}]}`)
	onExec(100, 0, claudeID, 1, testUID, 0)

	onFsEvent(100, "open", "/Users/dev/notes/todo.txt", "", "read", false, 1000, 0, testUID, 0, 0)
	onFsEvent(100, "open", "/Users/dev/src/main.go", "", "read", false, 1000, 0, testUID, 0, 0)
	onFsEvent(100, "open", "/etc/hosts", "", "read", false, 1000, 0, testUID, 0, 0)
	onFsEvent(100, "open", "/Users/dev/src/node_modules/x.js", "", "read", false, 1000, 0, testUID, 0, 0) // excluded
	onFsEvent(100, "open", "/Users/other/notes/todo.txt", "", "read", false, 1000, 0, testUID, 0, 0)      // another user

	frames := drainFrames(t)
	if len(frames) != 3 {
		t.Fatalf("want 3 in-scope frames, got %d: %+v", len(frames), frames)
	}
	for i, want := range []string{"/Users/dev/notes/todo.txt", "/Users/dev/src/main.go", "/etc/hosts"} {
		if frames[i].Payload.Path != want {
			t.Errorf("frame %d = %q, want %q", i, frames[i].Payload.Path, want)
		}
	}
	if statFiltered.Load() != 2 {
		t.Errorf("filtered counter = %d, want 2", statFiltered.Load())
	}
}

// The emitted frame must satisfy the wire contract
// (event_fs.schema.json, additionalProperties:false): required fields present,
// kind constant, result "observe", and no seq (the app stamps it).
func TestOnFsEventFrameShape(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 9, testUID, 0)

	onFsEvent(100, "rename", "/Users/dev/repo/a.go", "/Users/dev/repo/b.go", "", false, 1700000000000, 0, testUID, 0, 0)

	// Captured BEFORE drainFrames (which clears buf) so the raw-JSON check
	// below inspects the actual emitted bytes, not an already-emptied buffer.
	bufMu.Lock()
	raw := string(buf)
	bufMu.Unlock()

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	f := frames[0]
	if f.Kind != endpointwire.FsEventKind {
		t.Errorf("kind = %q, want %q", f.Kind, endpointwire.FsEventKind)
	}
	if f.Local == nil || f.Local.Profile != "claude-code" || f.Local.Exe != claudeID.SigningID ||
		f.Local.ExePath != claudeID.Path || f.Local.UID != testUID || f.Local.Result != "" || f.Local.Rule != "" {
		t.Errorf("local tag = %+v", f.Local)
	}
	if f.TS != 1700000000000 {
		t.Errorf("ts = %d", f.TS)
	}
	if f.Seq != 0 {
		t.Errorf("the ES extension must not stamp seq (the app owns it), got %d", f.Seq)
	}
	if f.Payload.Result != "observe" {
		t.Errorf("result = %q, want observe", f.Payload.Result)
	}
	if f.Payload.TargetPath != "/Users/dev/repo/b.go" {
		t.Errorf("target_path = %q", f.Payload.TargetPath)
	}
	if !strings.HasSuffix(f.SessionID, ":100:9") {
		t.Errorf("session_id should end in pid:pidversion, got %q", f.SessionID)
	}
	// access is omitempty: a non-open op must not emit "access":"" — the schema
	// enum is read|write|readwrite and would reject an empty string. Assert raw
	// is non-empty first so this check can never pass vacuously (e.g. if a
	// future change clears buf before we get here).
	if raw == "" {
		t.Fatal("captured raw buffer is empty; the access-omission check below would be vacuous")
	}
	if strings.Contains(raw, `"access"`) {
		t.Errorf("non-open op must omit access entirely, got %s", raw)
	}
}

func TestOnFsEventCoalescesRepeats(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	for i := 0; i < 5; i++ {
		onFsEvent(100, "open", "/Users/dev/repo/main.go", "", "read", false, int64(1000+i), 0, testUID, 0, 0)
	}
	if got := len(drainFrames(t)); got != 1 {
		t.Fatalf("repeated identical accesses should collapse to 1 frame, got %d", got)
	}
	if statCoalesced.Load() != 4 {
		t.Errorf("coalesced counter = %d, want 4", statCoalesced.Load())
	}
}

// Same id/identity as oneProfile, but shadow-denies the exact path oneProfile only
// observes — used to flip rules mid-window without losing the tracked pid
// (a new layer does not touch tree; the same profile id must resolve in both).
const oneProfileShadowDenyMain = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"claude-code","name":"Claude Code","rules":[{"signing_id":"com.example.claude"}],
	 "monitor_paths":["/Users/dev/repo"],"exclude_paths":["/Users/dev/repo/node_modules"],
	 "fs_reads":true,"fs_enforcement_mode":"shadow",
	 "fs_rules":[{"action":"deny","paths":["/Users/dev/repo/main.go"],"ops":["read"]}]}
]}`

// The coalesce key must fold in RESULT, not just (pid, op, access, path): an
// earlier OBSERVE of this exact access must never suppress a LATER
// would_deny/deny_unenforceable of the identical access within the same
// coalesce window — that would silence the one thing a "would-block is
// never silent" contract exists to guarantee.
func TestOnFsEventCoalesceKeyFoldsInResult(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	onFsEvent(100, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 || localResult(frames[0]) != "observe" {
		t.Fatalf("want 1 observe frame, got %+v", frames)
	}

	// Rules flip to shadow-deny the identical (pid, op, access, path), well
	// within the 5s coalesce window the observe above just occupied.
	useLayerJSON(t, oneProfileShadowDenyMain)
	onFsEvent(100, "open", "/Users/dev/repo/main.go", "", "read", false, 1000+2000, 0, testUID, 0, 0)
	frames = drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("a would_deny after an observe of the identical access must not be coalesced away, got %d frame(s): %+v", len(frames), frames)
	}
	if localResult(frames[0]) != "would_deny" || frames[0].Local.Rule != "local:claude-code/fs/0" {
		t.Errorf("local tag = %+v, want would_deny by the profile's rule", frames[0].Local)
	}
}

// Overflow must drop whole frames from the front and never hand the app a
// partial line — a truncated NDJSON line would fail to parse at ingest.
func TestAppendFrameOverflowDropsWholeLines(t *testing.T) {
	reset(t)

	line := []byte(`{"seq":0,"payload":{"path":"` + strings.Repeat("x", 4096) + `"}}`)
	for i := 0; i < (maxBuffer/len(line))+64; i++ {
		appendFrame(line)
	}

	bufMu.Lock()
	got := make([]byte, len(buf))
	copy(got, buf)
	bufMu.Unlock()

	if len(got) > maxBuffer {
		t.Errorf("buffer grew past the cap: %d > %d", len(got), maxBuffer)
	}
	if len(got) == 0 {
		t.Fatal("buffer should still hold recent frames")
	}
	if got[len(got)-1] != '\n' {
		t.Error("buffer must end on a frame boundary")
	}
	for _, l := range strings.Split(strings.TrimSpace(string(got)), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("overflow left a partial frame in the buffer: %v", err)
		}
	}
	if statOverflow.Load() == 0 {
		t.Error("overflow counter should record the dropped frames")
	}
}

// A deny frame lost to buffer overflow must still be COUNTED separately from
// routine observe drops — statOverflow alone can't tell an operator whether
// what got silently dropped was noise or the one record of a blocked op.
// Preferential retention is deferred; this only tests that the drop is
// observable.
func TestAppendFrameOverflowCountsEnforcementDrops(t *testing.T) {
	reset(t)

	// Planted at the very front of the buffer, so it's guaranteed to be
	// inside whatever the FIRST overflow trim reclaims (trims always cut from
	// the oldest/front end).
	denyLine := []byte(`{"payload":{"path":"/x","result":"deny"}}`)
	fillerLine := []byte(`{"payload":{"path":"` + strings.Repeat("x", 4096) + `","result":"observe"}}`)

	appendFrame(denyLine)
	for i := 0; i < (maxBuffer/len(fillerLine))+64; i++ {
		appendFrame(fillerLine)
	}

	if got := statEnforcementDropped.Load(); got != 1 {
		t.Fatalf("enforcement-dropped counter = %d, want 1 (the one deny frame pushed out by overflow)", got)
	}
	bufMu.Lock()
	stillPresent := bytes.Contains(buf, []byte(`"result":"deny"`))
	bufMu.Unlock()
	if stillPresent {
		t.Fatal("test invariant broken: the planted deny line should have been trimmed by overflow")
	}
}

// Fixtures for the fs rule decision seam: an "agent" profile (the default
// profile is off) whose fs rules deny touching /home/u/.ssh, under shadow and
// enforce fs_enforcement_mode respectively. monitor_paths is deliberately
// narrow (/workspace) and does NOT cover /home/u/.ssh — rule outcomes must
// surface regardless (they bypass the scope filter, unlike routine observe).
const (
	shadowDenySSHLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],"fs_reads":true,
		"fs_enforcement_mode":"shadow",
		"fs_rules":[{"action":"deny","paths":["/home/u/.ssh"],"ops":["read"]}]}]}`

	enforceDenySSHLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],"fs_reads":true,
		"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["/home/u/.ssh"],"ops":["write"]}]}]}`
)

var agentID = engine.Identity{SigningID: "com.test.agent"}

// Shadow mode never blocks (a notify means the op already happened), but it
// must still STAMP the outcome it would have taken, and that outcome must be
// visible even for a path outside the profile's monitor_paths — rule
// outcomes bypass the scope filter that routine observe respects.
func TestOnFsEventShadowStampsWouldDeny(t *testing.T) {
	reset(t)
	useLayerJSON(t, shadowDenySSHLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	// Outside monitor_paths but matching a shadow deny rule → would_deny is
	// still emitted (rule outcomes bypass the scope filter).
	onFsEvent(42, "open", "/home/u/.ssh/id_rsa", "", "read", false, 1_757_000_000_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != "would_deny" || frames[0].Local.Rule != "local:agent/fs/0" ||
		frames[0].Local.Profile != "agent" || frames[0].Payload.Result != engine.ResultObserve {
		t.Errorf("frame = %+v / %+v, want would_deny by the agent's rule in the local tag", frames[0].Payload, frames[0].Local)
	}

	// Outside monitor_paths, no rule match → still dropped: routine-observe
	// suppression is unchanged.
	onFsEvent(42, "open", "/etc/hosts", "", "read", false, 1_757_000_001_000, 0, testUID, 0, 0)
	if got := drainFrames(t); len(got) != 0 {
		t.Fatalf("unmatched observe outside scope must be dropped, got %d frame(s)", len(got))
	}

	// Inside monitor_paths, no rule match → plain observe, exactly as before.
	onFsEvent(42, "open", "/workspace/main.go", "", "read", false, 1_757_000_002_000, 0, testUID, 0, 0)
	frames = drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if localResult(frames[0]) != "observe" {
		t.Errorf("result = %q, want observe", localResult(frames[0]))
	}
}

// A NOTIFY event means the operation already happened, so even in enforce mode
// the fs core can never claim "deny" on this path — the AUTH tier is what
// actually blocks. If the rules say this op would be blocked, that can only
// mean AUTH didn't (or couldn't) stop it, so the notify path stamps
// deny_unenforceable in the local tag rather than a false "deny".
func TestOnFsEventEnforceNotifyIsUnenforceable(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenySSHLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	onFsEvent(42, "write", "/home/u/.ssh/id_rsa", "", "", false, 1_757_000_003_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if localResult(frames[0]) != "deny_unenforceable" || frames[0].Local.Rule != "local:agent/fs/0" ||
		frames[0].Payload.Result != engine.ResultObserve {
		t.Errorf("frame = %+v / %+v, want deny_unenforceable by the agent's rule in the local tag", frames[0].Payload, frames[0].Local)
	}
}

func TestSessionIDFormat(t *testing.T) {
	if got := sessionID("BOOT-UUID", 42, 3); got != "BOOT-UUID:42:3" {
		t.Errorf("sessionID = %q, want BOOT-UUID:42:3", got)
	}
}

// Fixtures for the AUTH decision seam: an "agent" profile whose fs rules deny
// delete+rename+create on /home/u/docs, enforce vs shadow mode ("create" is
// included so a link into a protected dir — which normalizes to op=link,
// class=create — can be exercised too). enforceDenySSHLayer (deny write on
// /home/u/.ssh, enforce mode) is reused from above for the AUTH_OPEN test.
const (
	enforceDenyDocsLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["/home/u/docs"],"ops":["delete","rename","create"]}]}]}`

	shadowDenyDocsLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"shadow",
		"fs_rules":[{"action":"deny","paths":["/home/u/docs"],"ops":["delete","rename","create"]}]}]}`

	// enforceDenyReadSSHLayer mirrors enforceDenySSHLayer but denies read instead
	// of write, for TestAuthOpenFlags_StripsReadDeniedAccess.
	enforceDenyReadSSHLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["/home/u/.ssh"],"ops":["read"]}]}]}`
)

// authOpenFlags strips exactly the denied access bits from an AUTH_OPEN,
// leaving the allowed bits untouched, and emits the deny frame the blocked
// NOTIFY never would have. An untracked pid is untouched (fail-open).
func TestAuthOpenFlags_StripsDeniedAccess(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenySSHLayer) // deny write on /home/u/.ssh, enforce mode
	onExec(42, 0, agentID, 1, testUID, 0)

	const fread, fwrite = 0x1, 0x2
	ts := int64(1_757_000_100_000)

	// write-deny on a readwrite open → write bit stripped, read allowed.
	got := authOpenFlags(42, 0, testUID, "/home/u/.ssh/id_rsa", fread|fwrite, ts)
	if got != fread {
		t.Fatalf("authOpenFlags = %#x, want FREAD only (%#x)", got, fread)
	}
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("a stripped open must emit exactly 1 deny frame, got %d", len(frames))
	}
	if localResult(frames[0]) != engine.ResultDeny || frames[0].Local.Rule != "local:agent/fs/0" || frames[0].Local.Profile != "agent" {
		t.Errorf("local tag = %+v, want %q by the agent's rule", frames[0].Local, engine.ResultDeny)
	}
	if frames[0].Payload.Op != "open" || frames[0].Payload.Access != "readwrite" {
		t.Errorf("op = %q access = %q, want open readwrite", frames[0].Payload.Op, frames[0].Payload.Access)
	}

	// read-only open unaffected: no bits to strip, no frame.
	if got := authOpenFlags(42, 0, testUID, "/home/u/.ssh/id_rsa", fread, ts+6000); got != fread {
		t.Errorf("read-only open changed: got %#x, want %#x", got, fread)
	}
	if got := len(drainFrames(t)); got != 0 {
		t.Errorf("an unaffected open must not emit a frame, got %d", got)
	}

	// untracked pid: everything allowed untouched, regardless of the rule.
	if got := authOpenFlags(7, 0, testUID, "/home/u/.ssh/id_rsa", fread|fwrite, ts+12000); got != fread|fwrite {
		t.Errorf("untracked pid flags changed: got %#x, want %#x", got, fread|fwrite)
	}
	if got := len(drainFrames(t)); got != 0 {
		t.Errorf("an untracked pid must never emit a frame, got %d", got)
	}
}

// The mirror image of the write-deny case above: a read-deny rule strips
// FREAD but leaves FWRITE untouched.
func TestAuthOpenFlags_StripsReadDeniedAccess(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyReadSSHLayer) // deny read on /home/u/.ssh, enforce mode
	onExec(42, 0, agentID, 1, testUID, 0)

	const fread, fwrite = 0x1, 0x2
	ts := int64(1_757_000_130_000)

	got := authOpenFlags(42, 0, testUID, "/home/u/.ssh/id_rsa", fread|fwrite, ts)
	if got != fwrite {
		t.Fatalf("authOpenFlags = %#x, want FWRITE only (%#x)", got, fwrite)
	}
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("a stripped open must emit exactly 1 deny frame, got %d", len(frames))
	}
	if localResult(frames[0]) != engine.ResultDeny {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDeny)
	}
}

// authFsAllow denies non-open AUTH events per the profile's fs rules, denies a
// rename OR a link when EITHER side matches (not just the source), never
// blocks for a profile in shadow mode, and fails open for an untracked pid.
func TestAuthFsAllow(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer) // deny delete+rename+create on /home/u/docs, enforce
	onExec(42, 0, agentID, 1, testUID, 0)

	ts := int64(1_757_000_200_000)

	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", ts); got != 0 {
		t.Fatalf("authFsAllow(unlink) = %d, want 0 (deny)", got)
	}
	frames := drainFrames(t)
	if len(frames) != 1 || localResult(frames[0]) != engine.ResultDeny {
		t.Fatalf("want exactly 1 deny frame, got %+v", frames)
	}

	// rename: deny when EITHER side matches — source is out of scope, target
	// is under /home/u/docs.
	if got := authFsAllow(42, 0, testUID, "rename", "/tmp/x", "/home/u/docs/f", ts+6000); got != 0 {
		t.Fatalf("authFsAllow(rename) = %d, want 0 (deny via target path)", got)
	}
	drainFrames(t)

	// link (also how the C bridge normalizes clone/copyfile) with an
	// unprotected SOURCE but a protected TARGET: `ln /tmp/x ~/docs/f`
	// materializes a new file inside the protected dir, so checking only the
	// source would miss it — the same either-side rule as rename, generalized.
	if got := authFsAllow(42, 0, testUID, "link", "/tmp/x", "/home/u/docs/f", ts+7000); got != 0 {
		t.Fatalf("authFsAllow(link, protected target) = %d, want 0 (deny via target path)", got)
	}
	frames = drainFrames(t)
	if len(frames) != 1 || localResult(frames[0]) != engine.ResultDeny {
		t.Fatalf("want exactly 1 deny frame for the link target-side bypass, got %+v", frames)
	}

	// untracked pid: fail open regardless of the rule.
	if got := authFsAllow(999, 0, testUID, "unlink", "/home/u/docs/f", "", ts+9000); got != 1 {
		t.Errorf("untracked pid must fail open, got %d", got)
	}
	if got := len(drainFrames(t)); got != 0 {
		t.Errorf("an untracked pid must never emit a frame, got %d", got)
	}

	// A profile in shadow mode never blocks at AUTH: shadow's role is to stamp
	// would_deny on the NOTIFY, not to deny here.
	useLayerJSON(t, shadowDenyDocsLayer)
	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", ts+12000); got != 1 {
		t.Errorf("shadow mode must never block at AUTH, got %d", got)
	}
	if got := len(drainFrames(t)); got != 0 {
		t.Errorf("an allowed op must not emit a deny frame, got %d", got)
	}
}

// The AUTH-path deny frame (emitLocalFsDeny, unlike onFsEvent's NOTIFY frame)
// must satisfy the exact same wire shape: no seq, access omitted for a
// non-open op (the schema enum is read|write|readwrite — an empty string
// would violate it), the frame's own result "observe", and the local result
// exactly "deny" with its rule (never would_deny or deny_unenforceable —
// those are NOTIFY-only outcomes; AUTH either allows or truly denies).
func TestAuthFsAllowDenyFrameShape(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 5, testUID, 0)

	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", 1_700_000_000_000); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny)", got)
	}

	// Captured BEFORE drainFrames (which clears buf) so the raw-JSON check
	// below inspects the actual emitted bytes.
	bufMu.Lock()
	raw := string(buf)
	bufMu.Unlock()

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	f := frames[0]
	if f.Kind != endpointwire.FsEventKind {
		t.Errorf("kind = %q, want %q", f.Kind, endpointwire.FsEventKind)
	}
	if f.Seq != 0 {
		t.Errorf("the ES extension must not stamp seq, got %d", f.Seq)
	}
	if f.Payload.Result != engine.ResultObserve {
		t.Errorf("result = %q, want %q", f.Payload.Result, engine.ResultObserve)
	}
	if f.Local == nil || f.Local.Result != engine.ResultDeny || f.Local.Rule != "local:agent/fs/0" ||
		f.Local.Profile != "agent" || f.Local.Exe != agentID.SigningID || f.Local.UID != testUID {
		t.Errorf("local tag = %+v, want exactly %q by the agent's rule", f.Local, engine.ResultDeny)
	}
	if !strings.HasSuffix(f.SessionID, ":42:5") {
		t.Errorf("session_id should end in pid:pidversion, got %q", f.SessionID)
	}
	if f.Payload.Op != "unlink" {
		t.Errorf("op = %q, want unlink", f.Payload.Op)
	}
	if f.Payload.TargetPath != "" {
		t.Errorf("target_path = %q, want empty (unlink carries no target)", f.Payload.TargetPath)
	}
	if raw == "" {
		t.Fatal("captured raw buffer is empty; the access-omission check below would be vacuous")
	}
	if strings.Contains(raw, `"access"`) {
		t.Errorf("a non-open AUTH deny frame must omit access entirely, got %s", raw)
	}
}

// --- NOTIFY echo of an op the AUTH tier already denied ----------------------
//
// Verified on device: a blocked unlink arrives TWICE. The AUTH client refuses
// it (result=deny; the syscall returns EPERM and the file survives) and the
// primary client is STILL handed the NOTIFY for that same refused syscall,
// which the notify path stamps deny_unenforceable — doubling every blocked op
// in the audit trail and reporting an enforced block as unenforceable. The
// control case from the same run is what keeps this from being fixed with a
// blanket "enforce mode ⇒ never stamp unenforceable": an op by a pid the AUTH
// client had not yet selected really did go through, and its
// deny_unenforceable is the only record that it did. So suppression is keyed
// on an actual AUTH refusal of that exact op, never on enforcement being on.

func TestAuthDenyEchoIsSuppressed(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_400_000)
	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", ts); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny)", got)
	}
	// The kernel's echo of the syscall it just refused, same pid/op/path/ms.
	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, ts, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want exactly 1 frame (the AUTH deny), got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultDeny {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDeny)
	}
	if got := statAuthDenyEcho.Load(); got != 1 {
		t.Errorf("statAuthDenyEcho = %d, want 1", got)
	}
}

// A pid AUTH never refused (never selected onto the AUTH client, or shadow
// mode, or a pre-policy fd) must still report deny_unenforceable — that frame
// is the only evidence the op got through.
func TestGenuineUnenforceableIsNotSuppressed(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, 1_757_000_401_000, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if localResult(frames[0]) != engine.ResultDenyUnenforceable {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDenyUnenforceable)
	}
	if got := statAuthDenyEcho.Load(); got != 0 {
		t.Errorf("statAuthDenyEcho = %d, want 0 — nothing was refused by AUTH", got)
	}
}

// One refusal suppresses at most one echo: a SECOND attempt at the same op
// that slipped past AUTH (enforcement torn down mid-flight, say) still
// reports, instead of hiding behind the first refusal's marker.
func TestAuthDenyEchoSuppressesOneEchoPerRefusal(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_402_000)
	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", ts); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny)", got)
	}
	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, ts, 0, testUID, 0, 0)   // echo
	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, ts+2, 0, testUID, 0, 0) // got through

	frames := drainFrames(t)
	if len(frames) != 2 {
		t.Fatalf("want 2 frames (AUTH deny + the unsuppressed notify), got %d: %+v", len(frames), frames)
	}
	if localResult(frames[1]) != engine.ResultDenyUnenforceable {
		t.Errorf("second frame result = %q, want %q", localResult(frames[1]), engine.ResultDenyUnenforceable)
	}
	if got := statAuthDenyEcho.Load(); got != 1 {
		t.Errorf("statAuthDenyEcho = %d, want 1", got)
	}
}

// An AUTH_OPEN is answered with es_respond_flags_result, never DENY, yet the
// kernel fails the whole open once any requested bit is stripped and still
// sends the NOTIFY_OPEN with the requested access. Seen on device: `cat` of a
// read-denied file, and an O_RDWR open with only read stripped, each was
// reported as deny + deny_unenforceable at the same millisecond. The strip is a
// refusal like any other, so its echo is suppressed.
func TestAuthOpenFlagStripEchoIsSuppressed(t *testing.T) {
	for _, tc := range []struct {
		name, layer, access string
		flags, want         uint32
	}{
		{"all stripped", enforceDenySSHLayer, "write", 0x2, 0},
		{"one bit stripped", enforceDenySSHLayer, "readwrite", 0x3, 0x1},
		// `cat` of a read-denied file: the case seen on device.
		{"read denied", enforceDenyReadSSHLayer, "read", 0x1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset(t)
			useLayerJSON(t, tc.layer)
			onExec(42, 0, agentID, 1, testUID, 0)

			const ts = int64(1_757_000_405_000)
			if got := authOpenFlags(42, 0, testUID, "/home/u/.ssh/id_rsa", tc.flags, ts); got != tc.want {
				t.Fatalf("authOpenFlags = %#x, want %#x", got, tc.want)
			}
			onFsEvent(42, "open", "/home/u/.ssh/id_rsa", "", tc.access, false, ts, 0, testUID, 0, 0) // echo

			frames := drainFrames(t)
			if len(frames) != 1 || localResult(frames[0]) != engine.ResultDeny {
				t.Fatalf("want only the AUTH deny, got %+v", frames)
			}
			if got := statAuthDenyEcho.Load(); got != 1 {
				t.Errorf("statAuthDenyEcho = %d, want 1", got)
			}
		})
	}
}

// A marker no echo matches is counted when it is dropped
// (statAuthDenyEchoUnused): the window in which it could have swallowed a
// genuine notify. One that is matched is not.
func TestAuthDenyMarkerUnusedIsCounted(t *testing.T) {
	reset(t)
	const ts = int64(1_757_000_500_000)
	markAuthDeny(42, "open", "/a", "", ts)
	markAuthDeny(42, "open", "/b", "", ts)
	if !consumeAuthDeny(42, "open", "/a", "", ts) {
		t.Fatal("the echo of /a must match its marker")
	}
	if got := statAuthDenyEchoUnused.Load(); got != 0 {
		t.Fatalf("unused = %d before any marker expired, want 0", got)
	}
	// /b's echo never came: it is dropped when a later notify looks it up.
	if consumeAuthDeny(42, "open", "/b", "", ts+authDenyEchoWindowMs+1) {
		t.Fatal("a marker past the window must not match")
	}
	if got := statAuthDenyEchoUnused.Load(); got != 1 {
		t.Errorf("unused = %d, want 1", got)
	}
	// Pruning counts too.
	markAuthDeny(42, "open", "/c", "", ts)
	authDenyMu.Lock()
	pruneAuthDenyLocked(ts + authDenyEchoWindowMs)
	authDenyMu.Unlock()
	if got := statAuthDenyEchoUnused.Load(); got != 2 {
		t.Errorf("unused = %d after prune, want 2", got)
	}
}

// The stats read prunes the markers no echo can still match, so the unused
// count is current without a later notify on the same key or a full map. A
// marker inside the lag stays: its echo may still be queued.
func TestStatsPruneCountsUnusedMarkers(t *testing.T) {
	reset(t)
	const ts = int64(1_757_000_600_000)
	for _, p := range []string{"/a", "/b", "/c"} {
		markAuthDeny(42, "open", p, "", ts)
	}
	pruneAuthDenyForStats(ts + authDenyStatsLagMs) // inside the lag + window
	if got := statAuthDenyEchoUnused.Load(); got != 0 {
		t.Fatalf("unused = %d inside the lag, want 0", got)
	}
	if !consumeAuthDeny(42, "open", "/a", "", ts+10) {
		t.Fatal("a late echo inside the window must still match its marker")
	}
	pruneAuthDenyForStats(ts + authDenyStatsLagMs + authDenyEchoWindowMs)
	if got := statAuthDenyEchoUnused.Load(); got != 2 {
		t.Fatalf("unused = %d after the stats prune, want 2 (/b and /c)", got)
	}
	if !strings.Contains(string(statsSnapshot(0, 0, false)), `"auth_deny_echo_unused":2`) {
		t.Fatal("stats do not report the pruned markers")
	}
}

// An open that strips nothing plants no marker, so a genuinely unenforceable
// write-open of the same path (a pre-policy fd, say) still reports.
func TestAuthOpenFlagsAllowedPlantsNoMarker(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenySSHLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_406_000)
	if got := authOpenFlags(42, 0, testUID, "/home/u/.ssh/id_rsa", 0x1, ts); got != 0x1 {
		t.Fatalf("authOpenFlags = %#x, want 0x1 (read allowed)", got)
	}
	onFsEvent(42, "open", "/home/u/.ssh/id_rsa", "", "write", false, ts+5, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 1 || localResult(frames[0]) != engine.ResultDenyUnenforceable {
		t.Fatalf("want one deny_unenforceable, got %+v", frames)
	}
	if got := statAuthDenyEcho.Load(); got != 0 {
		t.Errorf("statAuthDenyEcho = %d, want 0", got)
	}
}

// A marker older than the window is not an echo — the notify belongs to some
// later syscall AUTH didn't see, so it reports.
func TestAuthDenyEchoOutsideWindowStillReports(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_403_000)
	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", ts); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny)", got)
	}
	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, ts+authDenyEchoWindowMs, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 2 {
		t.Fatalf("want 2 frames (AUTH deny + late notify), got %d: %+v", len(frames), frames)
	}
	if localResult(frames[1]) != engine.ResultDenyUnenforceable {
		t.Errorf("late notify result = %q, want %q", localResult(frames[1]), engine.ResultDenyUnenforceable)
	}
	if got := statAuthDenyEcho.Load(); got != 0 {
		t.Errorf("statAuthDenyEcho = %d, want 0", got)
	}
}

// The kernel echoes every refused SYSCALL, but a retry loop's deny frames
// coalesce to one per window — so the marker has to be planted before the
// coalesce check, or every echo after the first would leak through as a
// deny_unenforceable.
func TestAuthDenyEchoMarkedEvenWhenDenyFrameCoalesces(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_404_000)
	for _, at := range []int64{ts, ts + 10} {
		if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", at); got != 0 {
			t.Fatalf("authFsAllow at %d = %d, want 0 (deny)", at, got)
		}
		onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, at, 0, testUID, 0, 0)
	}

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame (second deny coalesced, both echoes suppressed), got %d: %+v", len(frames), frames)
	}
	if got := statAuthDenyEcho.Load(); got != 2 {
		t.Errorf("statAuthDenyEcho = %d, want 2", got)
	}
}

// The AUTH and NOTIFY streams are separate ES client queues, so a tight retry
// loop delivers deny, deny, echo, echo just as readily as deny, echo, deny,
// echo. With one marker slot per key the second deny overwrote the first and
// BOTH echoes leaked through as deny_unenforceable — the reduced form of the
// double-report this whole mechanism exists to stop.
func TestAuthDenyEchoSuppressedWhenDeniesBatchAheadOfEchoes(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_406_000)
	for _, at := range []int64{ts, ts + 1} {
		if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", at); got != 0 {
			t.Fatalf("authFsAllow at %d = %d, want 0 (deny)", at, got)
		}
	}
	for _, at := range []int64{ts, ts + 1} {
		onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, at, 0, testUID, 0, 0)
	}

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame (the deny; second coalesced, both echoes suppressed), got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultDeny {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDeny)
	}
	if got := statAuthDenyEcho.Load(); got != 2 {
		t.Errorf("statAuthDenyEcho = %d, want 2", got)
	}
}

// The deny and its echo are separate ES messages with their own timestamps, so
// the echo's can land just before the deny's. That must not both leak the
// frame AND consume the marker.
func TestAuthDenyEchoToleratesNotifyTimestampSkew(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const ts = int64(1_757_000_407_000)
	if got := authFsAllow(42, 0, testUID, "unlink", "/home/u/docs/f", "", ts); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny)", got)
	}
	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, ts-2, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame (the AUTH deny), got %d: %+v", len(frames), frames)
	}
	if got := statAuthDenyEcho.Load(); got != 1 {
		t.Errorf("statAuthDenyEcho = %d, want 1", got)
	}
	// A notify far ahead of any marker is not an echo and still reports.
	onFsEvent(42, "unlink", "/home/u/docs/f", "", "", false, ts-authDenyEchoSkewMs-1, 0, testUID, 0, 0)
	if frames := drainFrames(t); len(frames) != 1 || localResult(frames[0]) != engine.ResultDenyUnenforceable {
		t.Fatalf("want 1 deny_unenforceable frame, got %+v", frames)
	}
}

// Markers whose echo never came are pruned by age before anything live is
// discarded: the old wholesale clear at the cap threw away markers for denies
// that were still in flight.
func TestAuthDenyMarkersPruneStaleBeforeDiscardingLiveOnes(t *testing.T) {
	reset(t)
	const stale = int64(1_700_000_000_000)
	for i := range authDenyEchoMax {
		markAuthDeny(int32(i), "unlink", "/home/u/docs/f", "", stale)
	}
	// Way past the window: this mark prunes every stale entry rather than
	// clearing the map wholesale, so the live marker it plants survives.
	live := stale + authDenyEchoWindowMs*10
	markAuthDeny(99, "unlink", "/home/u/docs/live", "", live)

	authDenyMu.Lock()
	keys, count := len(authDeny), authDenyCount
	authDenyMu.Unlock()
	if keys != 1 || count != 1 {
		t.Fatalf("after pruning: %d key(s)/%d marker(s), want 1/1", keys, count)
	}
	if !consumeAuthDeny(99, "unlink", "/home/u/docs/live", "", live) {
		t.Error("the live marker was discarded by the stale ones")
	}
}

// One key cannot consume the whole budget: a refusal storm on a single
// (pid, op, path) is bounded, and the newest markers — the ones whose echo is
// still plausibly coming — are the ones kept.
func TestAuthDenyMarkersBoundedPerKey(t *testing.T) {
	reset(t)
	const ts = int64(1_757_000_408_000)
	for i := range authDenyEchoPerKey + 10 {
		markAuthDeny(42, "unlink", "/home/u/docs/f", "", ts+int64(i))
	}
	authDenyMu.Lock()
	count := authDenyCount
	authDenyMu.Unlock()
	if count != authDenyEchoPerKey {
		t.Fatalf("authDenyCount = %d, want %d", count, authDenyEchoPerKey)
	}
	// The newest marker is still there to match its echo.
	if !consumeAuthDeny(42, "unlink", "/home/u/docs/f", "", ts+int64(authDenyEchoPerKey+9)) {
		t.Error("the newest marker was evicted")
	}
}

// --- Re-seed must not zero a live pidversion (fix round 2) ------------------
//
// esf_seed_tree (identity_darwin.c) always calls esfOnExec with
// pidversion=0 — it has no live incarnation to read for a bare pid off
// proc_listpids. A layer push re-runs esf_seed_tree over EVERY
// currently-running pid, including ones ALREADY tracked with a real, live
// pidversion from an earlier live EXEC/FORK. Overwriting that with 0 would
// degrade session_id tagging and — more importantly — disable
// parent-incarnation mismatch detection for this pid's children (a stored 0
// always zero-tolerance-passes) until this pid's own next fs event happens
// to self-heal it. The refresh of an already-tracked pid in onExec (a
// top-level process and a descendant alike) must keep an existing nonzero
// pidversion when the incoming value is 0; uid still refreshes
// unconditionally.
func TestOnExecReSeedDoesNotZeroLivePidversion(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	// Top-level process: already tracked (live exec, pidversion 7); a re-seed
	// of the same image (pidversion 0, as esf_seed_tree always passes) must
	// not clobber the live value.
	onExec(100, 0, claudeID, 7, testUID, 0)
	if tracked := onExec(100, 0, claudeID, 0, testUID, 0); !tracked { // simulated re-seed
		t.Fatal("a re-seed of a tracked top-level process must stay tracked")
	}
	treeMu.Lock()
	pi := tree[100]
	treeMu.Unlock()
	if pi.pidversion != 7 {
		t.Errorf("a top-level re-seed must not zero a live pidversion: got %d, want 7", pi.pidversion)
	}

	// A descendant tracked (via fork) with pidversion 7; a re-seed call for
	// the same pid (an image no profile owns, pidversion 0) must not clobber
	// it either.
	onFork(101, 100, 7, testUID, 7)
	if tracked := onExec(101, 100, engine.Identity{SigningID: "com.apple.sh"}, 0, testUID, 0); !tracked { // simulated re-seed
		t.Fatal("a re-seed call for an already-tracked descendant must stay tracked")
	}
	treeMu.Lock()
	pi = tree[101]
	treeMu.Unlock()
	if pi.pidversion != 7 {
		t.Errorf("a descendant's re-seed must not zero a live pidversion: got %d, want 7", pi.pidversion)
	}
}

// --- Parent-incarnation validation (hardening) ----------------------
//
// onExec's ppid-inherit branch and onFork key tree[ppid] by bare pid: a
// recycled parent pid (the tracked parent died, its EXIT was missed) would
// otherwise let an unrelated child inherit enforcement/attribution meant for
// a dead process. parentPidversion — the parent's incarnation as the C side
// read it off parent_audit_token (onExec) or the FORK message's own process
// (onFork) — guards against that. Zero-tolerance on both sides (an unknown
// incoming value, or a seeded/pre-hardening stored entry with pidversion 0)
// degrades to today's pid-only behavior rather than refusing to track. Every
// refusal (both nonzero, mismatched) counts statParentMismatch — otherwise
// this whole check would be invisible in the field.

// The ppid-inherit branch rejects a mismatched, both-nonzero parent
// incarnation, but still accepts a match and either zero-tolerance case.
func TestOnExecPpidInheritRejectsParentIncarnationMismatch(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0) // tree[100].pidversion == 1

	// Mismatched, both nonzero: reject, no insert.
	tracked := onExec(101, 100, engine.Identity{SigningID: "com.apple.sh"}, 3, testUID, 99)
	if tracked {
		t.Fatal("a mismatched parent incarnation must not inherit tracking")
	}
	treeMu.Lock()
	_, ok := tree[101]
	treeMu.Unlock()
	if ok {
		t.Error("pid must not be inserted on a parent incarnation mismatch")
	}
	if statParentMismatch.Load() != 1 {
		t.Errorf("statParentMismatch = %d, want 1", statParentMismatch.Load())
	}

	// Matching, both nonzero: accept.
	if tracked = onExec(102, 100, engine.Identity{SigningID: "com.apple.sh"}, 4, testUID, 1); !tracked {
		t.Fatal("a matching parent incarnation should inherit tracking")
	}
	if statParentMismatch.Load() != 1 {
		t.Errorf("a matching incarnation must not count as a mismatch: statParentMismatch = %d, want 1", statParentMismatch.Load())
	}

	// Zero-tolerance: incoming pidversion unknown (0) still inherits.
	if tracked = onExec(103, 100, engine.Identity{SigningID: "com.apple.sh"}, 5, testUID, 0); !tracked {
		t.Fatal("an unknown (0) incoming parent pidversion must still inherit tracking")
	}

	// Zero-tolerance: a seeded parent (stored pidversion 0) inherits
	// regardless of the incoming value.
	treeMu.Lock()
	tree[200] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 0, uid: testUID}
	treeMu.Unlock()
	if tracked = onExec(201, 200, engine.Identity{SigningID: "com.apple.sh"}, 6, testUID, 42); !tracked {
		t.Fatal("a seeded (pidversion 0) parent must still inherit tracking regardless of incoming value")
	}
}

// onFork rejects the same mismatch, self-healing exactly like the
// from-untracked-parent case (any stale tree[pid] left over is deleted).
func TestOnForkRejectsParentIncarnationMismatch(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0) // tree[100].pidversion == 1

	// Plant a stale leftover tree[101] entry — as if pid 101 was tracked
	// under a PREVIOUS incarnation whose EXIT was missed (the pid-reuse
	// hazard) — so the self-heal-on-mismatch path below has something to
	// actually delete, not just an absent key.
	treeMu.Lock()
	tree[101] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 9, uid: testUID}
	treeMu.Unlock()

	// Mismatched, both nonzero: reject + self-heal (delete the stale entry).
	tracked := onFork(101, 100, 5, testUID, 99)
	if tracked {
		t.Fatal("a mismatched parent incarnation must not be tracked via fork")
	}
	treeMu.Lock()
	_, ok := tree[101]
	treeMu.Unlock()
	if ok {
		t.Error("a parent-incarnation mismatch must self-heal: the stale tree[pid] entry must be deleted, not left behind")
	}
	if statParentMismatch.Load() != 1 {
		t.Errorf("statParentMismatch = %d, want 1", statParentMismatch.Load())
	}

	// Matching, both nonzero: accept.
	if tracked = onFork(102, 100, 5, testUID, 1); !tracked {
		t.Fatal("a matching parent incarnation should be tracked via fork")
	}
	if statParentMismatch.Load() != 1 {
		t.Errorf("a matching incarnation must not count as a mismatch: statParentMismatch = %d, want 1", statParentMismatch.Load())
	}

	// Zero-tolerance: incoming pidversion unknown (0) still tracks.
	if tracked = onFork(103, 100, 5, testUID, 0); !tracked {
		t.Fatal("an unknown (0) incoming parent pidversion must still be tracked via fork")
	}

	// Zero-tolerance: a seeded parent (stored pidversion 0) is tracked via
	// fork regardless of the incoming value — onExec already covers this
	// case; onFork must too.
	treeMu.Lock()
	tree[300] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 0, uid: testUID}
	treeMu.Unlock()
	if tracked = onFork(301, 300, 5, testUID, 42); !tracked {
		t.Fatal("a seeded (pidversion 0) parent must still be tracked via fork regardless of incoming value")
	}
}

// --- Lazy adoption of untracked descendants on the NOTIFY fs path ----------
//
// The primary NOTIFY client sees every process's fs events, including ones
// whose FORK/EXEC was missed entirely (the posix_spawn race). When the actor is untracked but its parent is tracked
// (same parent-incarnation rule as onExec/onFork above), onFsEvent now
// adopts it instead of dropping the event, healing one generation per event.

// Case 1: matching incarnation adopts, emits under the ancestor's profile,
// and leaves the pid tracked for subsequent events.
func TestOnFsEventAdoptsUntrackedChildOfTrackedParent(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0) // parent tracked, pidversion 1

	// pid 150 never observed via FORK/EXEC; the fs event's own parent
	// pidversion (1) matches what's stored for the tracked parent.
	adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, testUID, 100, 1)
	if !adopted {
		t.Fatal("an untracked pid whose parent is tracked (matching incarnation) should be adopted")
	}
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 emitted frame for the adopted pid, got %d", len(frames))
	}
	if frames[0].Local == nil || frames[0].Local.Profile != "claude-code" || frames[0].Local.Exe != claudeID.SigningID {
		t.Errorf("adopted frame tag = %+v, want the ancestor's profile %q and identity", frames[0].Local, "claude-code")
	}
	if !strings.HasSuffix(frames[0].SessionID, ":150:3") {
		t.Errorf("session_id = %q, want the adoptee's own pid:pidversion", frames[0].SessionID)
	}
	treeMu.Lock()
	pi, ok := tree[150]
	treeMu.Unlock()
	if !ok || pi.local != "claude-code" {
		t.Fatalf("adopted pid must now be tracked under the ancestor's profile, got %+v (ok=%v)", pi, ok)
	}
	if statAdopted.Load() != 1 {
		t.Errorf("statAdopted = %d, want 1", statAdopted.Load())
	}
}

// The return value of an adoption is the AUTH selection of the adoptee: a
// child of a process whose profile is not in Block is adopted (tracked, its
// event reported) but not selected.
func TestOnFsEventAdoptsWithoutSelectingForProfileNotInBlock(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	if onExec(100, 0, helperID, 1, testUID, 0) {
		t.Fatal("precondition: the helper's profile has no rules in Block, so it is not selected")
	}

	if onFsEvent(150, "write", "/workspace/out.txt", "", "", false, 1000, 3, testUID, 100, 1) {
		t.Fatal("an adoptee of a profile that is not in Block must not be selected on the AUTH client")
	}
	if frames := drainFrames(t); len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Profile != "helper" {
		t.Fatalf("want 1 frame under the helper profile, got %+v", frames)
	}
	if !isTracked(150) || statAdopted.Load() != 1 {
		t.Errorf("tracked = %v, statAdopted = %d, want the pid adopted", isTracked(150), statAdopted.Load())
	}
}

// Case 2: a mismatched, both-nonzero parent incarnation must not adopt.
func TestOnFsEventDoesNotAdoptOnParentIncarnationMismatch(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0) // tree[100].pidversion == 1

	adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, testUID, 100, 99)
	if adopted {
		t.Fatal("a mismatched parent incarnation must not adopt")
	}
	if got := drainFrames(t); len(got) != 0 {
		t.Fatalf("no frame should be emitted, got %d", len(got))
	}
	treeMu.Lock()
	_, ok := tree[150]
	treeMu.Unlock()
	if ok {
		t.Error("pid must not be inserted into tree on a mismatched incarnation")
	}
	if statUntracked.Load() != 1 {
		t.Errorf("statUntracked = %d, want 1", statUntracked.Load())
	}
	if statAdopted.Load() != 0 {
		t.Errorf("statAdopted = %d, want 0", statAdopted.Load())
	}
	if statParentMismatch.Load() != 1 {
		t.Errorf("statParentMismatch = %d, want 1", statParentMismatch.Load())
	}
}

// Case 3: zero-tolerance on both sides — a seeded parent (stored pidversion
// 0) adopts regardless of the incoming value, and an incoming pidversion of
// 0 (unknown/pre-v4) adopts regardless of the parent's stored value.
func TestOnFsEventAdoptsUnderZeroTolerance(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	// Seeded parent: stored pidversion 0 (as esf_seed_tree always produces).
	treeMu.Lock()
	tree[100] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 0, uid: testUID}
	treeMu.Unlock()
	if adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, testUID, 100, 7); !adopted {
		t.Fatal("a seeded parent (pidversion 0) must adopt regardless of the incoming parent pidversion")
	}
	drainFrames(t)

	// Tracked, non-seeded parent, but the incoming value is 0 (unknown).
	treeMu.Lock()
	tree[200] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 5, uid: testUID}
	treeMu.Unlock()
	if adopted := onFsEvent(250, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, testUID, 200, 0); !adopted {
		t.Fatal("an incoming parent pidversion of 0 (unknown) must still adopt")
	}
}

// Case 4: an untracked parent means nothing to adopt from — dropped exactly
// as before this hardening.
func TestOnFsEventDropsWhenParentAlsoUntracked(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)

	adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, testUID, 999, 0)
	if adopted {
		t.Fatal("an untracked parent must not trigger adoption")
	}
	if got := drainFrames(t); len(got) != 0 {
		t.Fatalf("want 0 frames, got %d", len(got))
	}
	if statUntracked.Load() != 1 {
		t.Errorf("statUntracked = %d, want 1", statUntracked.Load())
	}
}

// Adoption must not insert (or auth_select, or double-count) a pid when
// there's no local layer for the ACTOR's own uid — that entry could never be
// scoped/enforced against, and the C side would be told to AUTH-select a pid
// for no functional reason. The parent's user has a layer; the actor runs as
// another uid that has none. (The earlier
// version inserted + returned adopted=true BEFORE this check, triple-counting
// the event as seen+adopted+untracked.)
func TestOnFsEventDoesNotAdoptWithoutLayerForActorUID(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	const actorUID = testUID + 1
	treeMu.Lock()
	tree[100] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, pidversion: 1, uid: testUID}
	treeMu.Unlock()

	adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, actorUID, 100, 1)
	if adopted {
		t.Fatal("adoption must not proceed without a local layer for the actor's uid")
	}
	treeMu.Lock()
	_, ok := tree[150]
	treeMu.Unlock()
	if ok {
		t.Error("pid must not be inserted into the tree without a local layer")
	}
	if statAdopted.Load() != 0 {
		t.Errorf("statAdopted = %d, want 0", statAdopted.Load())
	}
	if statUntracked.Load() != 1 {
		t.Errorf("statUntracked = %d, want exactly 1 (not double/triple-counted)", statUntracked.Load())
	}
}

// --- Stale-pidversion self-heal ---------------
//
// kMutePrefixes (es_bridge_darwin.c) mutes NOTIFY_EXEC for anything exec'd
// under those program prefixes (TMPDIR-rooted toolchains like `go
// run`/npx, /System, /usr/lib, ...). A tracked process that re-execs under
// one of them generates no NOTIFY_EXEC at all, so onExec's already-tracked
// refresh branch never runs and its stored pidversion goes stale-nonzero
// forever. Without a self-heal, every later inherit/adoption attempt from
// ITS children would be refused as a parent-incarnation mismatch — a real
// capture regression versus pre-hardening behavior, not just an
// observability gap. onFsEvent heals this organically: any fs event from
// the tracked pid itself carries its CURRENT pidversion, which refreshes
// the stale stored one.
func TestOnFsEventRefreshesStalePidversionSoChildAdoptionSucceeds(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0) // tree[100].pidversion == 1

	// The parent re-exec'd under a muted program prefix: the kernel's
	// current incarnation is now pidversion 5, but tree[100] is still stuck
	// at 1 because that NOTIFY_EXEC never arrived at this client. Its own
	// next fs event carries the CURRENT pidversion (5) and must self-heal
	// the stale stored value.
	if adopted := onFsEvent(100, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 5, testUID, 0, 0); adopted {
		t.Fatal("an already-tracked pid's own fs event must never itself count as 'adopted'")
	}
	treeMu.Lock()
	pi := tree[100]
	treeMu.Unlock()
	if pi.pidversion != 5 {
		t.Fatalf("stale pidversion must self-heal on the pid's own next fs event: got %d, want 5", pi.pidversion)
	}
	drainFrames(t)

	// A child forked from THIS (now-current) incarnation is adoptable. Before
	// the self-heal above, this exact attempt would have been refused as a
	// parent-incarnation mismatch (stored 1 vs incoming 5).
	adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 2000, 6, testUID, 100, 5)
	if !adopted {
		t.Fatal("child adoption should succeed once the parent's stale pidversion has healed")
	}
	if statParentMismatch.Load() != 0 {
		t.Errorf("statParentMismatch = %d, want 0 (the self-heal must prevent this from ever looking like a mismatch)", statParentMismatch.Load())
	}
}

// Case 5: adoption is bounded by maxTree exactly like onFork/onExec's
// growth paths — a full tree skips the insert, counts tree_overflow, and the
// event still drops as untracked (no adoption happened).
func TestOnFsEventAdoptionRespectsTreeGrowthBound(t *testing.T) {
	reset(t)
	useLayerJSON(t, oneProfile)
	onExec(100, 0, claudeID, 1, testUID, 0)

	treeMu.Lock()
	for len(tree) < maxTree {
		tree[int32(1000+len(tree))] = procInfo{identity: claudeID, local: "claude-code", self: claudeID, localID: claudeID, uid: testUID}
	}
	treeMu.Unlock()

	adopted := onFsEvent(150, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 3, testUID, 100, 1)
	if adopted {
		t.Fatal("adoption past maxTree should be skipped")
	}
	if got := drainFrames(t); len(got) != 0 {
		t.Fatalf("want 0 frames, got %d", len(got))
	}
	treeMu.Lock()
	_, ok := tree[150]
	treeMu.Unlock()
	if ok {
		t.Error("pid must not be inserted past maxTree")
	}
	if statTreeOverflow.Load() != 1 {
		t.Errorf("statTreeOverflow = %d, want 1", statTreeOverflow.Load())
	}
	if statUntracked.Load() != 1 {
		t.Errorf("statUntracked = %d, want 1 (dropped as untracked after the failed adoption)", statUntracked.Load())
	}
}

// Case 7 (case 6 is the onExec/onFork pair above): an adopted descendant's
// event still goes through the normal enforcement-stamping path — a NOTIFY
// for an op an enforce-mode deny rule matches stamps deny_unenforceable
// (AUTH didn't/couldn't stop it; this op already happened), attributed to
// the ancestor's profile, exactly as an already-tracked descendant would.
func TestOnFsEventAdoptedDescendantGetsEnforcementStamping(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenySSHLayer) // deny write on /home/u/.ssh, enforce mode
	onExec(42, 0, agentID, 1, testUID, 0)

	adopted := onFsEvent(43, "write", "/home/u/.ssh/id_rsa", "", "", false, 1_757_000_400_000, 2, testUID, 42, 1)
	if !adopted {
		t.Fatal("an untracked child of a tracked process of a profile in Block should be adopted")
	}
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	if localResult(frames[0]) != engine.ResultDenyUnenforceable {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDenyUnenforceable)
	}
	if frames[0].Local.Profile != "agent" || frames[0].Local.Rule != "local:agent/fs/0" {
		t.Errorf("local tag = %+v, want the ancestor's profile %q and its rule", frames[0].Local, "agent")
	}
}

// The shadow/enforce agreement fixtures. A shadow run's whole purpose is to
// predict what turning enforcement on will break, so each pair below is
// authored identically apart from fs_enforcement_mode, and the tests assert the
// two tiers reach the SAME verdict on the same operation.
const (
	// Ordered rules: read is allowed, write is denied, on the same subtree.
	// An O_RDWR open exercises both, and first-match over a single combined
	// class would stop at the allow rule.
	shadowAllowReadDenyWriteLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],"fs_reads":true,
		"fs_enforcement_mode":"shadow",
		"fs_rules":[{"action":"allow","paths":["/workspace"],"ops":["read"]},
		            {"action":"deny","paths":["/workspace"],"ops":["write"]}]}]}`

	enforceAllowReadDenyWriteLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"allow","paths":["/workspace"],"ops":["read"]},
		            {"action":"deny","paths":["/workspace"],"ops":["write"]}]}]}`
)

// authFsAllow denies an op when EITHER side matches; the notify path must
// evaluate both sides too, or a shadow rollout reports "nothing to see here"
// for exactly the operations enforcement is about to start blocking, and
// destination-side deny_unenforceable outcomes never surface at all. Source is
// outside both the rule paths and monitor_paths, so only the destination can
// produce this frame.
func TestOnFsEventEvaluatesTargetPathInShadow(t *testing.T) {
	reset(t)
	useLayerJSON(t, shadowDenyDocsLayer) // shadow deny delete/rename/create on /home/u/docs
	onExec(42, 0, agentID, 1, testUID, 0)

	onFsEvent(42, "rename", "/tmp/source", "/home/u/docs/protected", "", false, 1_757_000_400_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame for the target-side match, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultWouldDeny {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultWouldDeny)
	}
	if frames[0].Payload.TargetPath != "/home/u/docs/protected" {
		t.Errorf("target_path = %q, want the destination that triggered the match",
			frames[0].Payload.TargetPath)
	}

	// link is the other target-carrying op (and how the C bridge normalizes
	// clone/copyfile), so it must behave the same — authFsAllow already denies
	// it via the target.
	onFsEvent(42, "link", "/tmp/source", "/home/u/docs/other", "", false, 1_757_000_401_000, 0, testUID, 0, 0)
	frames = drainFrames(t)
	if len(frames) != 1 || localResult(frames[0]) != engine.ResultWouldDeny {
		t.Fatalf("link into a protected dir must stamp would_deny, got %+v", frames)
	}
}

// The notify path's target-side verdict must agree with what AUTH actually
// does, mode for mode: enforce stamps deny_unenforceable on the NOTIFY (the op
// reached notify, so AUTH didn't stop it), never a false "deny".
func TestOnFsEventTargetPathEnforceIsUnenforceable(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	// AUTH denies this exact op (TestAuthFsAllow) — the notify tier's job is
	// to report it as unenforceable if it ever arrives here anyway.
	if got := authFsAllow(42, 0, testUID, "rename", "/tmp/source", "/home/u/docs/protected", 1_757_000_500_000); got != 0 {
		t.Fatalf("precondition: AUTH should deny this rename, got %d", got)
	}
	drainFrames(t)

	onFsEvent(42, "rename", "/tmp/source", "/home/u/docs/protected", "", false, 1_757_000_501_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultDenyUnenforceable {
		t.Errorf("result = %q, want %q", localResult(frames[0]), engine.ResultDenyUnenforceable)
	}
}

// Monitor scope considers the destination as well: a rename INTO a monitored
// subtree from outside it is an event about that subtree, and dropping it left
// a hole in capture that had nothing to do with rules.
func TestOnFsEventMonitorScopeCoversTargetPath(t *testing.T) {
	reset(t)
	useLayerJSON(t, shadowDenyDocsLayer) // monitor_paths ["/workspace"], no rule matches below
	onExec(42, 0, agentID, 1, testUID, 0)

	onFsEvent(42, "rename", "/tmp/source", "/workspace/landed.go", "", false, 1_757_000_600_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 in-scope frame via the destination, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultObserve {
		t.Errorf("result = %q, want observe (no rule matches this path)", localResult(frames[0]))
	}

	// Neither side in scope and no rule match → still dropped. Without this,
	// the assertion above would pass for a version that simply stopped
	// filtering.
	onFsEvent(42, "rename", "/tmp/source", "/tmp/dest", "", false, 1_757_000_601_000, 0, testUID, 0, 0)
	if got := drainFrames(t); len(got) != 0 {
		t.Fatalf("an out-of-scope rename with no rule match must stay suppressed, got %+v", got)
	}
}

// An O_RDWR open exercises read AND write. authOpenFlags has always evaluated
// those bits independently and strips each denied one; the notify path resolved
// a single combined "readwrite" class first-match-wins, so ordered rules that
// allow read before denying write answered "allow" while enforcement removed
// FWRITE. Shadow has to predict enforcement, so both tiers are asserted here
// against the same policy.
func TestOnFsEventReadWriteOpenEvaluatesEachAccess(t *testing.T) {
	reset(t)
	useLayerJSON(t, shadowAllowReadDenyWriteLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	onFsEvent(42, "open", "/workspace/main.go", "", "readwrite", false, 1_757_000_700_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultWouldDeny {
		t.Errorf("result = %q, want %q — the write half is denied, so the open is not an allow",
			localResult(frames[0]), engine.ResultWouldDeny)
	}

	// The read-only open under the same policy is genuinely allowed: the
	// assertion above must come from the write half, not from a blanket deny.
	onFsEvent(42, "open", "/workspace/main.go", "", "read", false, 1_757_000_701_000, 0, testUID, 0, 0)
	frames = drainFrames(t)
	if len(frames) != 1 || localResult(frames[0]) != engine.ResultAllow {
		t.Fatalf("a read-only open must stay allow, got %+v", frames)
	}

	// Enforcement's answer to the same O_RDWR open: FREAD survives, FWRITE is
	// stripped. This is the behavior shadow just predicted.
	reset(t)
	useLayerJSON(t, enforceAllowReadDenyWriteLayer)
	onExec(42, 0, agentID, 1, testUID, 0)
	const fread, fwrite = 0x1, 0x2
	if got := authOpenFlags(42, 0, testUID, "/workspace/main.go", fread|fwrite, 1_757_000_702_000); got != fread {
		t.Errorf("authOpenFlags = %#x, want %#x (write stripped, read kept)", got, fread)
	}
}

// Rule ORDER still decides within each access class — the split must not turn
// first-match-wins into "any deny anywhere wins". Here the allow comes first
// for write too, so the later deny never applies.
func TestOnFsEventReadWriteOpenPreservesFirstMatchPerClass(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"shadow",
		"fs_rules":[{"action":"allow","paths":["/workspace"]},
		            {"action":"deny","paths":["/workspace"],"ops":["write"]}]}]}`)
	onExec(42, 0, agentID, 1, testUID, 0)

	onFsEvent(42, "open", "/workspace/main.go", "", "readwrite", false, 1_757_000_800_000, 0, testUID, 0, 0)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultAllow {
		t.Errorf("result = %q, want allow — the unrestricted allow rule precedes the deny",
			localResult(frames[0]))
	}
}

// Two profiles with DIFFERENT enforcement postures on the same user — the
// shape both exec-ordering findings need. An exec that re-homes a pid from
// "agent" to "helper" swaps a deny rule for no rules at all, so any bogus
// identity transition shows up directly as an access that should have been
// blocked.
const agentAndInertHelperLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
	 "monitor_paths":["/workspace"],
	 "fs_enforcement_mode":"enforce",
	 "fs_rules":[{"action":"deny","paths":["/home/u/.ssh"],"ops":["read"]}]},
	{"id":"helper","name":"helper","rules":[{"signing_id":"com.test.helper"}],
	 "monitor_paths":["/workspace"]}
]}`

var helperID = engine.Identity{SigningID: "com.test.helper"}

const sshKeyPath = "/home/u/.ssh/id_rsa"

// A prospective exec must not take effect before the kernel commits it.
// AUTH_EXEC is delivered while the exec is still held, and the exec can still
// fail — image activation can fail, and another ES client subscribed to
// AUTH_EXEC can deny it (Apple delivers AUTH messages to every subscriber and
// the most restrictive response wins, so being the last subscriber to run
// guarantees nothing). A failed exec produces no NOTIFY_EXEC, so nothing ever
// arrives to undo a premature commit.
//
// The bypass that makes this P1: the surviving process is still the enforced
// agent, but the tree now holds the inert helper's policy, so a read that was
// denied a moment ago succeeds. An attacker needs only to ATTEMPT an exec of
// an image belonging to a laxer profile — it does not need to succeed.
func TestAuthExec_FailedExecKeepsTheRunningImagePolicy(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	const fread = 0x1
	if got := authOpenFlags(42, 0, testUID, sshKeyPath, fread, 1_757_100_000_000); got != 0 {
		t.Fatalf("precondition: the agent's read should be denied, got flags %#x", got)
	}

	// AUTH_EXEC for a prospective exec into the inert helper. The kernel has
	// not committed it and — in this scenario — never will.
	onAuthExec(42, 0, helperID, 2, testUID, 0)

	if got := authOpenFlags(42, 0, testUID, sshKeyPath, fread, 1_757_100_001_000); got != 0 {
		t.Errorf("after a FAILED prospective exec the still-running agent's read returned flags %#x, want 0: "+
			"the pending exec was committed over the surviving image's policy", got)
	}
}

// The other half of the same contract: when the exec DOES commit, NOTIFY_EXEC
// must land the new identity. Without this, the fix above could trivially
// "pass" by ignoring AUTH_EXEC entirely and never re-homing anything.
func TestAuthExec_CommittedExecAppliesTheNewPolicy(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onExec(42, 0, agentID, 1, testUID, 0)

	onAuthExec(42, 0, helperID, 2, testUID, 0) // prospective
	onExec(42, 0, helperID, 2, testUID, 0)     // NOTIFY_EXEC: the exec committed

	const fread = 0x1
	if got := authOpenFlags(42, 0, testUID, sshKeyPath, fread, 1_757_100_002_000); got != fread {
		t.Errorf("after a COMMITTED exec into the inert helper, flags = %#x, want %#x", got, fread)
	}
}

// AUTH_EXEC exists to cover the new image's very first operation, which can run
// before NOTIFY_EXEC is processed. For a pid that was not tracked at all
// pre-exec, the pending state is the only thing that can supply a policy in
// that window — so "don't commit early" must not become "don't know anything
// early".
func TestAuthExec_PendingCoversAnUntrackedPidUntilNotify(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)

	const fread = 0x1
	// Nothing tracked yet: fail-open, as always for an unknown pid.
	if got := authOpenFlags(77, 0, testUID, sshKeyPath, fread, 1_757_100_003_000); got != fread {
		t.Fatalf("precondition: an untracked pid must fail open, got %#x", got)
	}

	onAuthExec(77, 0, agentID, 1, testUID, 0) // about to become the enforced agent

	if got := authOpenFlags(77, 0, testUID, sshKeyPath, fread, 1_757_100_004_000); got != 0 {
		t.Errorf("the new image's first read returned flags %#x, want 0: the pending exec "+
			"must supply a policy for a pid with no committed entry", got)
	}
}

// ES guarantees message ordering WITHIN a client, not across them. AUTH_EXEC
// rides the AUTH client and NOTIFY_EXEC the primary one, so an older
// NOTIFY_EXEC can still be queued when a newer exec has already been decided.
// Applied unconditionally it restores the older identity over the newer one —
// and because the older image belongs to a profile with no rules, the
// currently running agent's denied read becomes allowed.
func TestOnExec_StaleNotifyDoesNotOverwriteNewerTransition(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)

	onExec(42, 0, helperID, 1, testUID, 0) // helper, incarnation 1
	onExec(42, 0, agentID, 2, testUID, 0)  // newer exec: the enforced agent, incarnation 2

	const fread = 0x1
	if got := authOpenFlags(42, 0, testUID, sshKeyPath, fread, 1_757_100_010_000); got != 0 {
		t.Fatalf("precondition: the agent's read should be denied, got flags %#x", got)
	}

	// The primary client's NOTIFY_EXEC for incarnation 1, delivered late.
	onExec(42, 0, helperID, 1, testUID, 0)

	if got := authOpenFlags(42, 0, testUID, sshKeyPath, fread, 1_757_100_011_000); got != 0 {
		t.Errorf("a stale NOTIFY_EXEC for incarnation 1 re-homed the running incarnation 2 "+
			"to the inert helper: flags = %#x, want 0", got)
	}
	treeMu.Lock()
	pi := tree[42]
	treeMu.Unlock()
	if pi.local != "agent" || pi.pidversion != 2 {
		t.Errorf("tree entry = {profile:%q pidversion:%d}, want {agent 2}", pi.local, pi.pidversion)
	}
}

// The stale guard must not swallow legitimate transitions. Seeded entries carry
// pidversion 0 ("unknown"), every live exec moves the version forward, and the
// re-seed walk passes 0 — none of those are stale, and rejecting them would
// silently stop tracking real processes.
func TestOnExec_StaleGuardAcceptsForwardAndUnknownVersions(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)

	onExec(42, 0, helperID, 2, testUID, 0)
	onExec(42, 0, agentID, 3, testUID, 0) // forward: accepted
	treeMu.Lock()
	pi := tree[42]
	treeMu.Unlock()
	if pi.local != "agent" || pi.pidversion != 3 {
		t.Fatalf("forward transition rejected: {profile:%q pidversion:%d}", pi.local, pi.pidversion)
	}

	// The re-seed walk (esf_seed_tree) always passes 0. It must still be
	// applied, and must not zero the stored live version.
	onExec(42, 0, agentID, 0, testUID, 0)
	treeMu.Lock()
	pi = tree[42]
	treeMu.Unlock()
	if pi.local != "agent" || pi.pidversion != 3 {
		t.Errorf("re-seed with pidversion 0 mishandled: {profile:%q pidversion:%d}, want {agent 3}", pi.local, pi.pidversion)
	}

	// An entry whose stored version is unknown (0) accepts any live version.
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onExec(43, 0, agentID, 0, testUID, 0)
	onExec(43, 0, helperID, 5, testUID, 0)
	treeMu.Lock()
	pi = tree[43]
	treeMu.Unlock()
	if pi.local != "helper" || pi.pidversion != 5 {
		t.Errorf("transition from an unknown stored version rejected: {profile:%q pidversion:%d}", pi.local, pi.pidversion)
	}
}

// A held exec that never commits leaves a pending entry with nothing to clear
// it — a failed exec produces no NOTIFY_EXEC. Exit is where it is reclaimed,
// so a recycled pid never inherits the previous occupant's un-landed exec.
func TestAuthExec_PendingIsReclaimedOnExit(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)

	onAuthExec(77, 0, agentID, 1, testUID, 0)
	treeMu.Lock()
	_, pending := pendingExec[77]
	treeMu.Unlock()
	if !pending {
		t.Fatal("precondition: the held exec should be pending")
	}

	onExit(77)

	treeMu.Lock()
	_, pending = pendingExec[77]
	treeMu.Unlock()
	if pending {
		t.Error("a pending exec survived the process exiting; a recycled pid would inherit it")
	}
	const fread = 0x1
	if got := authOpenFlags(77, 0, testUID, sshKeyPath, fread, 1_757_100_020_000); got != fread {
		t.Errorf("after exit the pid must fail open again, got flags %#x", got)
	}
}

// Cross-client reordering must be visible in gwfs_stats: silently refusing
// messages is the right behaviour, but an operator debugging "why did this
// process's policy not change" needs to know it is happening at all.
func TestStatsReportStaleExec(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)

	onExec(42, 0, agentID, 2, testUID, 0)
	onExec(42, 0, helperID, 1, testUID, 0) // stale
	if got := statStaleExec.Load(); got != 1 {
		t.Fatalf("statStaleExec = %d, want 1", got)
	}
	if raw := string(statsSnapshot(0, 0, false)); !strings.Contains(raw, `"stale_exec":1`) {
		t.Errorf("stats should report the stale-exec counter, got %s", raw)
	}
}

// The stats object has exactly these keys (the host app decodes them by name),
// and bad_push reports the rejected local layer pushes.
func TestStatsSnapshotShape(t *testing.T) {
	reset(t)
	statBadPush.Store(2)
	var got map[string]any
	if err := json.Unmarshal(statsSnapshot(7, 0, true), &got); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"seen", "untracked", "filtered", "coalesced", "emitted", "overflow", "enforcement_dropped",
		"truncated", "buffered_bytes", "tracked_pids", "status", "bad_push", "layer_save_failed",
		"auth_select_failures", "auth_panic_recovered", "tree_overflow",
		"adopted", "parent_mismatch", "auth_deny_echo", "auth_deny_echo_unused", "stale_exec",
		"fs_enforce_on", "auth_client_active", "all_auth_active", "all_auth_denied",
		"all_auth_panic_recovered", "all_auth_select_failures",
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("stats lack %q", k)
		}
		delete(got, k)
	}
	if len(got) != 0 {
		t.Errorf("stats have unexpected keys: %v", got)
	}
	raw := string(statsSnapshot(7, 0, true))
	for _, part := range []string{`"bad_push":2`, `"truncated":7`, `"auth_client_active":true`, `"fs_enforce_on":false`} {
		if !strings.Contains(raw, part) {
			t.Errorf("stats lack %s: %s", part, raw)
		}
	}
}

// The AUTH tier is the only observer of a DENIED op: the kernel never delivers
// its NOTIFY event, so the deny frame emitted from here can be the first and
// only frame a process ever produces. If the stored incarnation is still the
// startup walk's 0 seed at that moment, the frame is tagged session_id
// ":pid:0" while the net/http producer — reading a live audit token — reports
// the true ":pid:pidversion". The two streams are joined on session_id, so
// the blocked op would appear nowhere in the file activity: enforcement
// silently invisible.
func TestAuthFsAllowHealsSeededPidversionOnDenyFrame(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 0, testUID, 0) // seeded by the startup walk: pidversion unknown

	if got := authFsAllow(42, 4242, testUID, "unlink", "/home/u/docs/f", "", 1_700_000_000_000); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny)", got)
	}

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 deny frame, got %d", len(frames))
	}
	if !strings.HasSuffix(frames[0].SessionID, ":42:4242") {
		t.Errorf("session_id = %q, want the live pidversion 4242 from the AUTH message's "+
			"audit token; a :42:0 tag never joins to the conversation", frames[0].SessionID)
	}

	treeMu.Lock()
	pv := tree[42].pidversion
	treeMu.Unlock()
	if pv != 4242 {
		t.Errorf("tree pidversion = %d, want 4242 healed into the entry so later "+
			"frames for this pid agree with this one", pv)
	}
}

// Same heal via AUTH_OPEN, which reaches procForAuth through authOpenFlags and
// emits its deny frame from the flag-stripping path rather than the allow/deny
// one.
func TestAuthOpenFlagsHealsSeededPidversionOnDenyFrame(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer) // deny read on /home/u/.ssh
	onExec(42, 0, agentID, 0, testUID, 0)

	const fread = 0x1
	if got := authOpenFlags(42, 77, testUID, sshKeyPath, fread, 1_757_100_000_000); got != 0 {
		t.Fatalf("authOpenFlags = %#x, want 0 (read stripped)", got)
	}

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want 1 deny frame, got %d", len(frames))
	}
	if !strings.HasSuffix(frames[0].SessionID, ":42:77") {
		t.Errorf("session_id = %q, want the live pidversion 77", frames[0].SessionID)
	}
}

// The heal is forward-only, matching onFsEvent. ES orders messages within a
// client but not across them, so the AUTH client can deliver a message for an
// incarnation the primary client has already superseded. Applying it would undo
// the newer exec's version and re-enable the parent-mismatch zero-tolerance
// path for this pid's children.
func TestProcForAuthDoesNotHealBackward(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 9, testUID, 0)

	if got := authFsAllow(42, 7, testUID, "unlink", "/home/u/docs/f", "", 1_700_000_000_000); got != 0 {
		t.Fatalf("authFsAllow = %d, want 0 (deny); the stale version must not change the verdict", got)
	}

	treeMu.Lock()
	pv := tree[42].pidversion
	treeMu.Unlock()
	if pv != 9 {
		t.Errorf("tree pidversion = %d, want 9 preserved against the older incarnation 7", pv)
	}
	if n := statStaleExec.Load(); n != 1 {
		t.Errorf("statStaleExec = %d, want 1: a refused backward heal must be counted, "+
			"not silently dropped", n)
	}
	if !strings.HasSuffix(drainFrames(t)[0].SessionID, ":42:9") {
		t.Error("the deny frame must carry the newer stored incarnation, not the stale one")
	}
}

// A PENDING entry describes the image a held exec is about to become, and its
// pidversion came from that AUTH_EXEC message — not from the process acting
// now. Healing it would overwrite a prospective identity with a live one.
func TestProcForAuthDoesNotHealPendingExec(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onAuthExec(77, 0, agentID, 1, testUID, 0)

	const fread = 0x1
	if got := authOpenFlags(77, 4242, testUID, sshKeyPath, fread, 1_757_100_004_000); got != 0 {
		t.Fatalf("authOpenFlags = %#x, want 0: the pending exec still supplies the policy", got)
	}

	treeMu.Lock()
	pv, ok := pendingExec[77]
	treeMu.Unlock()
	if !ok {
		t.Fatal("pending entry disappeared")
	}
	if pv.pidversion != 1 {
		t.Errorf("pending pidversion = %d, want 1 left untouched by the live AUTH value", pv.pidversion)
	}
}

// With pendingExec full, onAuthExec selects the exec (here into the agent,
// whose profile is in Block) without recording it. The new image's ops then
// reach AUTH before NOTIFY_EXEC with a pidversion AHEAD of the committed
// entry's: that entry belongs to the old image, so the new incarnation must
// not be healed onto it (laundering). NOTIFY_EXEC commits the new identity.
func TestProcForAuthDoesNotHealForwardWithoutPending(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onExec(42, 0, helperID, 1, testUID, 0)
	treeMu.Lock()
	for i := range maxTree {
		pendingExec[int32(100000+i)] = procInfo{}
	}
	treeMu.Unlock()

	if !onAuthExec(42, 0, agentID, 2, testUID, 0) {
		t.Fatal("onAuthExec must still select the exec when the pending table is full")
	}
	treeMu.Lock()
	_, recorded := pendingExec[42]
	treeMu.Unlock()
	if recorded {
		t.Fatal("precondition: a full pending table records nothing")
	}

	const fread = 0x1
	authOpenFlags(42, 2, testUID, sshKeyPath, fread, 1_757_100_010_000)
	treeMu.Lock()
	pi := tree[42]
	treeMu.Unlock()
	if pi.pidversion != 1 || pi.local != "helper" {
		t.Fatalf("tree entry = %s/%d, want helper/1: the new image's incarnation was healed onto the old image's entry", pi.local, pi.pidversion)
	}

	if !onExec(42, 0, agentID, 2, testUID, 0) { // NOTIFY_EXEC commits the new image
		t.Error("the committed exec into the agent must be selected")
	}
	treeMu.Lock()
	pi = tree[42]
	treeMu.Unlock()
	if pi.pidversion != 2 || pi.local != "agent" {
		t.Errorf("after NOTIFY_EXEC entry = %s/%d, want agent/2", pi.local, pi.pidversion)
	}
}

// A profile whose exclude_paths is ["/"] has an empty scope: its routine
// accesses emit nothing, while a shadow deny of the all-programs chain still
// reports would_deny against the tracked process.
const excludeAllLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"claude-code","name":"Claude Code","rules":[{"signing_id":"com.example.claude"}],
	 "exclude_paths":["/"],"fs_reads":true}],
	"all_programs":{"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["/Users/dev/keys"],"ops":["read"]}]}}`

func TestOnFsEventExcludedScopeReportsOnlyRuleOutcome(t *testing.T) {
	reset(t)
	useLayerJSON(t, excludeAllLayer)
	onExec(100, 0, claudeID, 1, testUID, 0)

	onFsEvent(100, "open", "/Users/dev/repo/main.go", "", "read", false, 1000, 0, testUID, 0, 0)
	onFsEvent(100, "open", "/Users/dev/keys/id_rsa", "", "read", false, 1001, 0, testUID, 0, 0)

	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("want only the all-programs would_deny frame, got %d: %+v", len(frames), frames)
	}
	if localResult(frames[0]) != engine.ResultWouldDeny || frames[0].Local.Profile != "claude-code" || frames[0].Local.Rule != "local:all/fs/0" {
		t.Errorf("local tag = %+v, want would_deny for claude-code by the all-programs rule", frames[0].Local)
	}
	if statFiltered.Load() != 1 {
		t.Errorf("filtered counter = %d, want 1 (the routine read)", statFiltered.Load())
	}
}

// The AUTH client can see the new image's ops before NOTIFY_EXEC (other client)
// commits the exec. The pending entry's pidversion comes from the AUTH_EXEC
// target, so an op carrying it is the new image: judge it under the pending
// policy, and leave the committed entry alone rather than stamping the new
// pidversion onto the old image's identity.
func TestProcForAuthUsesPendingExecWhenLivePidversionMatches(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onExec(42, 0, helperID, 1, testUID, 0)    // inert helper, committed
	onAuthExec(42, 0, agentID, 2, testUID, 0) // execs into the enforced agent

	const fread = 0x1
	if got := authOpenFlags(42, 2, testUID, sshKeyPath, fread, 1_757_100_000_000); got != 0 {
		t.Fatalf("authOpenFlags = %#x, want 0: the post-exec image must be judged under the agent's rules", got)
	}
	frames := drainFrames(t)
	if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Profile != "agent" ||
		localResult(frames[0]) != engine.ResultDeny || !strings.HasSuffix(frames[0].SessionID, ":42:2") {
		t.Fatalf("want one agent deny frame tagged :42:2, got %+v", frames)
	}

	treeMu.Lock()
	pi := tree[42]
	treeMu.Unlock()
	if pi.local != "helper" || pi.pidversion != 1 {
		t.Errorf("committed entry = %s/%d, want helper/1 untouched until NOTIFY_EXEC", pi.local, pi.pidversion)
	}
}

// The match must be exact: an op still carrying the committed incarnation is
// the old image (the exec may never land), so the pending policy must not
// reach it — in either direction.
func TestProcForAuthIgnoresPendingExecForOtherPidversion(t *testing.T) {
	reset(t)
	useLayerJSON(t, agentAndInertHelperLayer)
	onExec(42, 0, agentID, 1, testUID, 0)
	onAuthExec(42, 0, helperID, 2, testUID, 0)

	const fread = 0x1
	if got := authOpenFlags(42, 1, testUID, sshKeyPath, fread, 1_757_100_000_000); got != 0 {
		t.Errorf("authOpenFlags = %#x, want 0: the running agent must keep its deny while the exec is held", got)
	}
}

// The AUTH heal refreshes uid together with pidversion, exactly like the
// NOTIFY heal in onFsEvent: both come from the same live audit token.
func TestProcForAuthHealsUIDWithPidversion(t *testing.T) {
	reset(t)
	useLayerJSON(t, enforceDenyDocsLayer)
	onExec(42, 0, agentID, 0, testUID, 0)

	authFsAllow(42, 4242, testUID+1, "unlink", "/home/u/docs/f", "", 1_700_000_000_000)

	treeMu.Lock()
	pi := tree[42]
	treeMu.Unlock()
	if pi.pidversion != 4242 || pi.uid != testUID+1 {
		t.Errorf("tree entry = pidversion %d uid %d, want 4242 / %d healed together", pi.pidversion, pi.uid, testUID+1)
	}
}
