package fsmon

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

const (
	testUID  = uint32(1001)
	testHome = "/home/dev"
)

type recSink struct {
	mu     sync.Mutex
	frames []endpointwire.FsEventFrame
}

func (s *recSink) FsEvent(f endpointwire.FsEventFrame) {
	s.mu.Lock()
	s.frames = append(s.frames, f)
	s.mu.Unlock()
}

func (s *recSink) drain() []endpointwire.FsEventFrame {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.frames
	s.frames = nil
	return out
}

// newMon returns a monitor whose only local layer is testUID's: layerJSON
// compiled for home ("" is the built-in default profile alone).
func newMon(t *testing.T, layerJSON, home string) (*Monitor, *recSink) {
	t.Helper()
	sink := &recSink{}
	m := New(sink, nil)
	var f *profile.File
	if layerJSON != "" {
		var err error
		if f, err = profile.Parse([]byte(layerJSON)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := profile.Compile(f, profile.Options{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	m.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == testUID {
			return l
		}
		return nil
	}, l.WantsReads)
	return m, sink
}

// oneProfile is a layer with one user profile (reads on) and the default
// profile off: only claude and its descendants are tracked.
const oneProfile = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"claude-code","name":"Claude Code","rules":[{"path":"/usr/local/bin/claude"}],"fs_reads":true,
	 "monitor_paths":["/home/dev/repo"],"exclude_paths":["/home/dev/repo/node_modules"]}
]}`

// anyProfile owns every program, scoped to /home/dev/repo.
const anyProfile = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"any","name":"Any","rules":[{"path":"/**"}],"monitor_paths":["/home/dev/repo"]}
]}`

const homeProfile = `{"version":1,"default_profile":{"disabled":true},"profiles":[
	{"id":"claude-code","name":"Claude Code","rules":[{"path":"/usr/local/bin/claude"}],"fs_reads":true,
	 "monitor_paths":["~/docs","$HOME/src","/etc"],
	 "exclude_paths":["~/src/node_modules"]}
]}`

var claudeID = engine.Identity{Path: "/usr/local/bin/claude", CDHash: "abc"}

func TestOnExecTracksMatchingProcessOnly(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 7, testUID)
	m.OnExec(200, engine.Identity{Path: "/usr/bin/other"}, 1, testUID)
	if !m.Tracked(100) {
		t.Fatal("matching process should be tracked")
	}
	m.treeMu.Lock()
	pi := m.tree[100]
	m.treeMu.Unlock()
	if pi.local != "claude-code" || pi.localID != claudeID || pi.start != 7 {
		t.Errorf("tracked wrong metadata: %+v", pi)
	}
	if m.Tracked(200) {
		t.Error("non-matching process must not be tracked")
	}
}

func TestOnExecUntracksAfterExecingOut(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 1, testUID)
	m.OnExec(100, engine.Identity{Path: "/bin/sh"}, 2, testUID)
	if m.Tracked(100) {
		t.Error("execing a non-matching image should drop the pid")
	}
}

func TestOnForkInheritsAndOnExitPrunes(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 1, testUID)
	m.OnFork(101, 100, 42, testUID)
	m.treeMu.Lock()
	child, ok := m.tree[101]
	m.treeMu.Unlock()
	if !ok || child.local != "claude-code" || child.start != 42 {
		t.Fatalf("child: ok=%v %+v", ok, child)
	}
	m.OnFork(300, 299, 1, testUID)
	if m.Tracked(300) {
		t.Error("child of unmonitored parent must not be tracked")
	}
	m.onExitAt(101, 5000)
	if !m.Tracked(101) || m.Live(101) {
		t.Error("an exited pid stays attributable (tombstone) but is not live")
	}
	m.OnFork(102, 101, 1, testUID)
	if m.Tracked(102) {
		t.Error("a tombstone must not seed new children")
	}
	m.pruneExitedAt(5000 + exitGrace)
	if !m.Tracked(101) {
		t.Error("tombstone must survive until the grace period has elapsed")
	}
	m.pruneExitedAt(5000 + exitGrace + 1)
	if m.Tracked(101) {
		t.Error("tombstone should be pruned after the grace period")
	}
}

func TestOnFsEventDropsUntrackedProcess(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.OnFsEvent(999, "open", "/home/dev/repo/main.go", "", "read", false, 1000)
	if got := sink.drain(); len(got) != 0 {
		t.Fatalf("untracked pid must emit nothing, got %d", len(got))
	}
	if m.Stats().Untracked != 1 {
		t.Errorf("untracked = %d", m.Stats().Untracked)
	}
}

func TestOnFsEventAppliesPathFilter(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 1, testUID)
	m.OnFsEvent(100, "open", "/home/dev/repo/main.go", "", "read", false, 1000)
	m.OnFsEvent(100, "open", "/home/dev/repo/node_modules/x/index.js", "", "read", false, 1000)
	m.OnFsEvent(100, "open", "/home/dev/secrets.txt", "", "read", false, 1000)
	frames := sink.drain()
	if len(frames) != 1 || frames[0].Payload.Path != "/home/dev/repo/main.go" {
		t.Fatalf("frames: %+v", frames)
	}
	if m.Stats().Filtered != 2 {
		t.Errorf("filtered = %d", m.Stats().Filtered)
	}
}

func TestOnFsEventFrameShape(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 9, testUID)
	m.OnFsEvent(100, "rename", "/home/dev/repo/a.go", "/home/dev/repo/b.go", "", false, 1700000000000)
	frames := sink.drain()
	if len(frames) != 1 {
		t.Fatalf("want 1 frame, got %d", len(frames))
	}
	f := frames[0]
	if f.Kind != endpointwire.FsEventKind || f.Local == nil || f.Local.Profile != "claude-code" || f.Local.UID != testUID || f.Local.Result != "" || f.TS != 1700000000000 || f.Seq != 0 || f.Payload.Result != "observe" || f.Payload.TargetPath != "/home/dev/repo/b.go" {
		t.Errorf("frame %+v", f)
	}
	if !strings.HasSuffix(f.SessionID, ":100:9") {
		t.Errorf("session_id %q", f.SessionID)
	}
	raw, _ := json.Marshal(f)
	if strings.Contains(string(raw), `"access"`) {
		t.Errorf("non-open op must omit access: %s", raw)
	}
}

func TestOnFsEventCoalescesRepeats(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 1, testUID)
	for i := 0; i < 5; i++ {
		m.OnFsEvent(100, "open", "/home/dev/repo/main.go", "", "read", false, int64(1000+i))
	}
	if got := len(sink.drain()); got != 1 {
		t.Fatalf("got %d frames", got)
	}
	if m.Stats().Coalesced != 4 {
		t.Errorf("coalesced = %d", m.Stats().Coalesced)
	}
}

func TestCoalesce(t *testing.T) {
	m := New(nil, nil)
	if !m.coalesce(1, "open", "read", "/a", 1000) {
		t.Fatal("first should emit")
	}
	if m.coalesce(1, "open", "read", "/a", 1500) {
		t.Fatal("dup within window should drop")
	}
	if !m.coalesce(1, "open", "read", "/a", 1000+coalesceWindowMs+1) {
		t.Fatal("past window should emit")
	}
	for _, c := range []struct {
		pid              int32
		op, access, path string
	}{{1, "open", "read", "/b"}, {2, "open", "read", "/a"}, {1, "write", "", "/a"}, {1, "open", "write", "/a"}} {
		if !m.coalesce(c.pid, c.op, c.access, c.path, 1500) {
			t.Errorf("distinct key %+v should emit", c)
		}
	}
}

// "~" and "$HOME" in a profile's paths are its user's home.
func TestHomeRelativeScope(t *testing.T) {
	m, sink := newMon(t, homeProfile, testHome)
	m.OnExec(100, claudeID, 1, testUID)
	m.OnFsEvent(100, "open", "/home/dev/docs/plan.md", "", "read", false, 1000)
	m.OnFsEvent(100, "open", "/home/dev/src/main.go", "", "read", false, 1000)
	m.OnFsEvent(100, "open", "/home/dev/src/node_modules/x.js", "", "read", false, 1000)
	m.OnFsEvent(100, "open", "/home/other/docs/plan.md", "", "read", false, 1000)
	frames := sink.drain()
	if len(frames) != 2 || frames[0].Payload.Path != "/home/dev/docs/plan.md" || frames[1].Payload.Path != "/home/dev/src/main.go" {
		t.Fatalf("frames: %+v", frames)
	}
}

func TestDescendantExecPreservesProfile(t *testing.T) {
	m, sink := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 1, testUID)
	m.OnFork(101, 100, 2, testUID)
	m.OnExec(101, engine.Identity{Path: "/usr/bin/helper"}, 2, testUID)
	m.OnFsEvent(101, "open", "/home/dev/repo/file", "", "read", false, 1000)
	frames := sink.drain()
	if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Profile != "claude-code" {
		t.Fatalf("lost descendant: %+v", frames)
	}
	m.OnExec(101, engine.Identity{Path: "/usr/bin/helper"}, 3, testUID)
	if m.Tracked(101) {
		t.Fatal("reused pid inherited stale tracking")
	}
}
