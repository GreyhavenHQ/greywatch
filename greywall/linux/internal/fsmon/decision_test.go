package fsmon

import (
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A profile's file rules give the frame's local outcome: none with the
// rules off (the profile's scope alone decides), would_deny in Watch,
// deny_unenforceable in Block (a notification comes after the fact). The
// destination of a rename counts too.
func TestLocalFsRuleModes(t *testing.T) {
	for _, mode := range []string{"off", "shadow", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			m, sink := newMon(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[{"id":"claude-code","name":"Claude Code","rules":[{"path":"/usr/local/bin/claude"}],"monitor_paths":["/unrelated"],"fs_enforcement_mode":"`+mode+`","fs_rules":[{"action":"allow","paths":["~/vault"],"ops":["read"]},{"action":"deny","paths":["~/vault"],"ops":["write","rename"]}]}]}`, testHome)
			m.OnExec(100, claudeID, 7, testUID)
			m.OnFsEvent(100, "open", testHome+"/vault/id", "", "readwrite", false, 1000)
			frames := sink.drain()
			if mode == "off" {
				if len(frames) != 0 {
					t.Fatal("rules that are off must respect the profile's scope")
				}
				return
			}
			want := engine.ResultWouldDeny
			if mode == "enforce" {
				want = engine.ResultDenyUnenforceable
			}
			check := func(what string) {
				t.Helper()
				if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Result != want ||
					frames[0].Local.Rule != "local:claude-code/fs/1" || frames[0].Payload.Result != engine.ResultObserve {
					t.Fatalf("%s: got %+v; want %s", what, frames, want)
				}
			}
			check("open")
			m.OnFsEvent(100, "rename", "/tmp/source", testHome+"/vault/dest", "", false, 1001)
			frames = sink.drain()
			check("destination denial")
		})
	}
}

// A new layer's outcome for the same operation is a new row, inside the
// coalescing window too.
func TestLocalOutcomeChangesAreNotCoalesced(t *testing.T) {
	raw := `{"version":1,"default_profile":{"disabled":true},"profiles":[{"id":"claude-code","name":"Claude Code","rules":[{"path":"/usr/local/bin/claude"}],"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["/tmp"]}]}]}`
	compile := func(src string) *profile.Layer {
		f, err := profile.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		l, err := profile.Compile(f, profile.Options{Home: testHome})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := compile(raw)
	sink := &recSink{}
	m := New(sink, nil)
	m.SetLocalLayers(func(uint32) *profile.Layer { return l }, func() bool { return false })
	m.OnExec(100, claudeID, 7, testUID)
	m.OnFsEvent(100, "write", "/tmp/file", "", "", false, 1000)
	l = compile(strings.Replace(raw, `"deny"`, `"allow"`, 1))
	m.OnFsEvent(100, "write", "/tmp/file", "", "", false, 1001)
	frames := sink.drain()
	if len(frames) != 2 || frames[0].Local == nil || frames[1].Local == nil ||
		frames[0].Local.Result != engine.ResultWouldDeny || frames[1].Local.Result != engine.ResultAllow {
		t.Fatalf("got %+v", frames)
	}
}

// A fanotify open does not say read or write: it gets no rule outcome.
func TestUnknownOpenAccessDoesNotInventReadVerdict(t *testing.T) {
	m, sink := newMon(t, `{"version":1,"default_profile":{"disabled":true},"profiles":[{"id":"claude-code","name":"Claude Code","rules":[{"path":"/usr/local/bin/claude"}],"fs_reads":true,"monitor_paths":["/tmp"],"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["/tmp"],"ops":["read"]}]}]}`, testHome)
	m.OnExec(100, claudeID, 7, testUID)
	m.OnFsEvent(100, "open", "/tmp/file", "", "", false, 1000)
	frames := sink.drain()
	if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Result != "" || frames[0].Local.Rule != "" ||
		frames[0].Payload.Result != engine.ResultObserve {
		t.Fatalf("unknown access reported a rule outcome: %+v", frames)
	}
}

func TestStrongerFsResult(t *testing.T) {
	order := []string{engine.ResultObserve, engine.ResultAllow, engine.ResultWouldDeny, engine.ResultDenyUnenforceable, engine.ResultDeny}
	for i, a := range order {
		for j, b := range order {
			want := a
			if j > i {
				want = b
			}
			if got := strongerFsResult(a, b); got != want {
				t.Errorf("strongerFsResult(%s, %s) = %s, want %s", a, b, got, want)
			}
		}
	}
}
