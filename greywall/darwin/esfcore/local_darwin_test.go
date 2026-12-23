package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

func useLocalLayer(t *testing.T) {
	t.Helper()
	l, err := profile.Compile(nil, profile.Options{Home: testHome})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(testUID, l)
	t.Cleanup(func() { localLayers.Set(testUID, nil) })
}

var editorID = engine.Identity{SigningID: "com.example.editor", Path: "/Applications/Editor.app/Contents/MacOS/Editor"}

// The default profile tracks the process, but the AUTH client is never asked
// to select it.
func TestLocalOnlyProcessIsTrackedNotSelected(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	if onExec(300, 1, editorID, 3, testUID, 0) {
		t.Fatal("local-only exec returned true (would AUTH-select)")
	}
	if onFork(301, 300, 4, testUID, 3) {
		t.Fatal("local-only fork returned true (would AUTH-select)")
	}
	treeMu.Lock()
	pi, ok := tree[301]
	treeMu.Unlock()
	if !ok || pi.local != profile.DefaultID || pi.localID != editorID || pi.identity != editorID {
		t.Fatalf("child entry = %+v, tracked=%v", pi, ok)
	}
}

// Writes are captured with the local tag; read-only opens are not.
func TestLocalOnlyEventsTagged(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	onExec(310, 1, editorID, 3, testUID, 0)

	onFsEvent(310, "open", "/Users/dev/notes.txt", "", "read", false, 1000, 3, testUID, 1, 0)
	onFsEvent(310, "write", "/Users/dev/notes.txt", "", "", false, 1001, 3, testUID, 1, 0)
	onFsEvent(310, "create", "/Library/Foo/bar.plist", "", "", false, 1002, 3, testUID, 1, 0)

	frames := drainFrames(t)
	if len(frames) != 2 {
		t.Fatalf("frames = %d, want 2 (the read is dropped)", len(frames))
	}
	for _, f := range frames {
		if f.Local == nil || f.Local.Profile != profile.DefaultID || f.Local.UID != testUID {
			t.Fatalf("tag = %+v", f.Local)
		}
		if f.Local.Exe != editorID.SigningID {
			t.Fatalf("exe = %q", f.Local.Exe)
		}
	}
}

// Without a local layer for its user a process is not tracked: not at its
// exec (AUTH_EXEC or NOTIFY_EXEC), and its file events are dropped. Another
// user's layer does not count.
func TestNoLocalLayerTracksNothing(t *testing.T) {
	reset(t)
	const other = testUID + 1
	l, err := profile.Compile(nil, profile.Options{Home: "/Users/other"})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(other, l)
	t.Cleanup(func() { localLayers.Set(other, nil) })

	if onAuthExec(330, 1, editorID, 3, testUID, 0) || onExec(330, 1, editorID, 3, testUID, 0) {
		t.Fatal("exec selected without a local layer")
	}
	treeMu.Lock()
	n, pend := len(tree), len(pendingExec)
	treeMu.Unlock()
	if n != 0 || pend != 0 {
		t.Fatalf("tree = %d pending = %d entries without a local layer, want 0", n, pend)
	}
	onFsEvent(330, "write", "/Users/dev/x", "", "", false, 3000, 3, testUID, 1, 0)
	if frames := drainFrames(t); len(frames) != 0 {
		t.Fatalf("frames = %+v", frames)
	}
	if statUntracked.Load() != 1 {
		t.Errorf("untracked counter = %d, want 1", statUntracked.Load())
	}

	// A tracked entry whose user's layer went away stays (availability fails
	// open) and its events are dropped as untracked.
	useLocalLayer(t)
	onExec(331, 1, editorID, 3, testUID, 0)
	localLayers.Set(testUID, nil)
	onExec(331, 1, curlID, 4, testUID, 0)
	if pi := treeEntry(t, 331); pi.pidversion != 3 || pi.self != editorID {
		t.Fatalf("entry changed without a layer: %+v", pi)
	}
	onFsEvent(331, "write", "/Users/dev/y", "", "", false, 3001, 3, testUID, 1, 0)
	if frames := drainFrames(t); len(frames) != 0 {
		t.Fatalf("frames without a layer = %+v", frames)
	}
	if statUntracked.Load() != 2 {
		t.Errorf("untracked counter = %d, want 2", statUntracked.Load())
	}
}

// A rejected push must not disturb the layer already in force — losing
// monitoring because of one bad message would be worse than ignoring it.
func TestRejectedPushKeepsPreviousLayer(t *testing.T) {
	reset(t)
	t.Cleanup(func() { localLayers.Set(testUID, nil) })
	if err := applyLocalLayer(testUID, []byte(`{"uid":501,"home":"/Users/dev","file":{"version":1,"sensitive_paths":["~/vault"]}}`)); err != nil {
		t.Fatalf("good push refused: %v", err)
	}
	before := localLayers.Get(testUID)
	for _, bad := range []string{
		`{"uid":501,"home":"/Users/dev","file":{"version":1,"profiles":[{"id":"x","rules":[{"path":"[bad"}]}]}}`,
		`{"uid":501,"home":"/Users/dev","file":{"version":1,"no_such_field":true}}`,
		`{"uid":501,"home":"relative","file":null}`,
		`not json`,
	} {
		if err := applyLocalLayer(testUID, []byte(bad)); err == nil {
			t.Fatalf("a malformed push was accepted: %s", bad)
		}
		if got := localLayers.Get(testUID); got != before {
			t.Fatalf("the previous layer must stay live after a refused push: %s", bad)
		}
	}
	if !isSensitiveFor(testUID, "/Users/dev/vault/key") {
		t.Error("the previous layer is not in force")
	}
}

// Two users each get their OWN layer, compiled for their own home: a path
// under one user's home is not sensitive for the other.
func TestPerUIDLayerHome(t *testing.T) {
	reset(t)
	const other = testUID + 1
	t.Cleanup(func() {
		localLayers.Set(testUID, nil)
		localLayers.Set(other, nil)
	})
	if err := applyLocalLayer(testUID, []byte(`{"uid":501,"home":"/Users/dev","file":null}`)); err != nil {
		t.Fatal(err)
	}
	if err := applyLocalLayer(other, []byte(`{"uid":502,"home":"/Users/other","file":null}`)); err != nil {
		t.Fatal(err)
	}
	onSensitiveOpen(600, "/Users/other/.ssh/id_ed25519", "read", 2, testUID, curlID, 1, true, false) // not dev's home
	onSensitiveOpen(601, "/Users/dev/.ssh/id_ed25519", "read", 2, other, curlID, 2, true, false)     // not other's home
	if frames := drainFrames(t); len(frames) != 0 {
		t.Fatalf("another user's home matched: %+v", frames)
	}
	onSensitiveOpen(600, "/Users/dev/.ssh/id_ed25519", "read", 2, testUID, curlID, 3, true, false)
	onSensitiveOpen(601, "/Users/other/.ssh/id_ed25519", "read", 2, other, curlID, 4, true, false)
	frames := drainFrames(t)
	if len(frames) != 2 || frames[0].Local.UID != testUID || frames[1].Local.UID != other {
		t.Fatalf("frames = %+v", frames)
	}
}

// Counter growth between drains becomes one audit event per reason, with the
// delta as its count.
func TestAuditCounterDeltas(t *testing.T) {
	reset(t)
	auditCounters()
	auditBuf.Drain()
	statOverflow.Add(12)
	statTreeOverflow.Add(3)
	auditCounters()
	got := map[audit.Reason]int64{}
	for _, l := range strings.Split(strings.TrimSpace(string(auditBuf.Drain())), "\n") {
		var e audit.Event
		if err := json.Unmarshal([]byte(l), &e); err == nil {
			got[e.Reason] = e.Count
		}
	}
	if got[audit.RingOverflow] != 12 || got[audit.TreeOverflow] != 3 {
		t.Fatalf("audit = %v", got)
	}
	auditCounters()
	if out := auditBuf.Drain(); out != nil {
		t.Fatalf("no growth, but drained %s", out)
	}
}

// The OPEN subscription follows the layers: wanted when a
// profile of any user reports reads (updateOptionalEvents passes
// AnyWantsReads to the bridge).
func TestOptionalEventsFollowReads(t *testing.T) {
	reset(t)
	// Default profile: reads off, writes via CLOSE.
	useLocalLayer(t)
	if localLayers.AnyWantsReads() {
		t.Fatal("default profile: OPEN wanted")
	}
	// The default profile reports reads.
	l, _ := profile.Compile(&profile.File{Version: 1, Default: profile.DefaultSettings{FsReads: true}}, profile.Options{Home: testHome})
	localLayers.Set(testUID, l)
	if !localLayers.AnyWantsReads() {
		t.Fatal("fs_reads on the default profile: OPEN not wanted")
	}
	// A user profile reports reads.
	useLayerJSON(t, `{"version":1,"profiles":[{"id":"editor","rules":[{"signing_id":"com.example.editor"}],"fs_reads":true}]}`)
	if !localLayers.AnyWantsReads() {
		t.Fatal("fs_reads on a user profile: OPEN not wanted")
	}
	// Another user's layer counts: the client is system-wide.
	useLocalLayer(t)
	const other = testUID + 1
	localLayers.Set(other, l)
	t.Cleanup(func() { localLayers.Set(other, nil) })
	if !localLayers.AnyWantsReads() {
		t.Fatal("fs_reads in another user's layer: OPEN not wanted")
	}
	updateOptionalEvents()
}

var curlID = engine.Identity{SigningID: "com.apple.curl", Path: "/usr/bin/curl"}

// Sensitive-read client: an untracked process reading ~/.ssh is recorded with
// its exact time and the sensitive flag; non-sensitive paths are not.
func TestSensitiveOpenUntracked(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	onSensitiveOpen(500, "/Users/dev/.ssh/id_ed25519", "read", 2, testUID, curlID, 123456, true, false)
	onSensitiveOpen(500, "/Users/dev/.sshx/notes", "read", 2, testUID, curlID, 123457, true, false)
	frames := drainFrames(t)
	if len(frames) != 1 {
		t.Fatalf("frames = %+v", frames)
	}
	f := frames[0]
	if f.TS != 123456 || f.Local == nil || !f.Local.Sensitive || f.Local.Exe != curlID.SigningID || f.Local.UID != testUID {
		t.Fatalf("frame = %+v / %+v", f, f.Local)
	}
}

// A sensitive read that only the sensitive-read client sees
// (here an untracked cat) carries the rules' outcome: the secrets preset in
// Watch gives would_deny with the all-programs rule ref; in Block (no AUTH
// client refused it) deny_unenforceable; an owner (ssh) stays observe.
func TestSensitiveOpenRuleOutcome(t *testing.T) {
	catID := engine.Identity{SigningID: "com.apple.cat", Path: "/bin/cat"}
	realSSH := engine.Identity{SigningID: "com.apple.ssh", Path: "/usr/bin/ssh"} // codesign -dv /usr/bin/ssh
	key := testHome + "/.ssh/id_greywatch_test"
	for _, c := range []struct{ mode, want string }{
		{"shadow", engine.ResultWouldDeny},
		{"enforce", engine.ResultDenyUnenforceable},
	} {
		reset(t)
		useLayerJSON(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"`+c.mode+`","fs_presets":["secrets"]}}`)
		onSensitiveOpen(530, key, "read", 2, testUID, catID, 1000, true, false)
		onSensitiveOpen(531, key, "read", 2, testUID, realSSH, 1001, true, false)
		fr := drainFrames(t)
		if len(fr) != 2 {
			t.Fatalf("%s: frames = %+v", c.mode, fr)
		}
		if l := fr[0].Local; l == nil || l.Result != c.want || !strings.HasPrefix(l.Rule, "local:all/fs/") || !l.Sensitive {
			t.Fatalf("%s: cat tag = %+v", c.mode, fr[0].Local)
		}
		if l := fr[1].Local; l == nil || (l.Result != "" && l.Result != engine.ResultObserve) || l.Rule != "" {
			t.Fatalf("%s: ssh (owner) tag = %+v", c.mode, fr[1].Local)
		}
	}
}

// When the main client subscribes to OPEN and tracks the pid, it owns the
// read: the sensitive client skips it, and the main client emits it tagged.
func TestSensitiveOwnedByMainClient(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	onExec(510, 1, curlID, 2, testUID, 0)
	onSensitiveOpen(510, "/Users/dev/.aws/credentials", "read", 2, testUID, curlID, 1, true, true)
	if frames := drainFrames(t); len(frames) != 0 {
		t.Fatalf("sensitive client did not defer: %+v", frames)
	}
	// Reads are not opted in, but a sensitive read is still emitted.
	onFsEvent(510, "open", "/Users/dev/.aws/credentials", "", "read", false, 2, 2, testUID, 1, 0)
	onFsEvent(510, "open", "/Users/dev/notes.txt", "", "read", false, 3, 2, testUID, 1, 0)
	frames := drainFrames(t)
	if len(frames) != 1 || frames[0].Local == nil || !frames[0].Local.Sensitive || frames[0].Payload.Path != "/Users/dev/.aws/credentials" {
		t.Fatalf("frames = %+v", frames)
	}
	// Not subscribed to OPEN on the main client: the sensitive client owns it.
	onSensitiveOpen(510, "/Users/dev/.aws/credentials", "read", 2, testUID, curlID, 4, true, false)
	if frames := drainFrames(t); len(frames) != 1 {
		t.Fatalf("sensitive client should own it: %+v", frames)
	}
}

// No local layer for the uid: nothing recorded.
func TestSensitiveNoLayer(t *testing.T) {
	reset(t)
	onSensitiveOpen(520, "/Users/dev/.ssh/id_ed25519", "read", 2, testUID, curlID, 1, true, false)
	if frames := drainFrames(t); len(frames) != 0 {
		t.Fatalf("frames = %+v", frames)
	}
}

// A local-layer push is installed only for the XPC caller's uid.
func TestLocalLayerPushBoundToCaller(t *testing.T) {
	reset(t)
	const other = testUID + 1
	t.Cleanup(func() { localLayers.Set(other, nil) })
	push := []byte(`{"uid":502,"home":"/Users/other","file":null}`)
	if err := applyLocalLayer(testUID, push); err == nil || localLayers.Get(other) != nil {
		t.Fatal("push for another uid accepted")
	}
	if err := applyLocalLayer(other, push); err != nil || localLayers.Get(other) == nil {
		t.Fatalf("own push refused: %v", err)
	}
}
