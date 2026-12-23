package main

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// useRulesLayer installs a layer whose "editor" profile enforces fs rules
// (deny ~/.ssh, writes to ~/secrets) and whose "viewer" profile only shadows.
func useRulesLayer(t *testing.T) {
	t.Helper()
	f, err := profile.Parse([]byte(`{"version":1,"profiles":[
		{"id":"editor","rules":[{"signing_id":"com.example.editor"}],"fs_enforcement_mode":"enforce",
		 "fs_rules":[{"action":"deny","paths":["~/.ssh/**"]},{"action":"deny","paths":["~/secrets/**"],"ops":["write"]}]},
		{"id":"viewer","rules":[{"signing_id":"com.example.viewer"}],"fs_enforcement_mode":"shadow",
		 "fs_rules":[{"action":"deny","paths":["/etc/hosts"]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(f, profile.Options{Home: testHome})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(testUID, l)
	t.Cleanup(func() {
		localLayers.Set(testUID, nil)
		updateAuthClient()
	})
}

var viewerID = engine.Identity{SigningID: "com.example.viewer", Path: "/Applications/Viewer.app/Contents/MacOS/Viewer"}

// Only processes of a profile that enforces fs rules are selected
// on the AUTH client, and the AUTH client is on for them.
func TestLocalFsRulesSelect(t *testing.T) {
	reset(t)
	useRulesLayer(t)
	if !updateAuthClient() {
		t.Fatal("AUTH client not wanted for an enforcing local profile")
	}
	if !onExec(400, 1, editorID, 3, testUID, 0) {
		t.Fatal("enforcing local profile: exec not selected")
	}
	if !onFork(401, 400, 4, testUID, 3) {
		t.Fatal("child of an enforcing local profile not selected")
	}
	if onExec(402, 1, viewerID, 3, testUID, 0) {
		t.Fatal("shadow local profile selected")
	}
	other := engine.Identity{SigningID: "com.example.other"}
	if onExec(403, 1, other, 3, testUID, 0) {
		t.Fatal("default profile selected")
	}
}

// updateAuthClient recomputes fsEnforceOn on every call, in both directions:
// a layer that drops enforcement must flip it back, not just latch true once
// (this is also what tells the C side to tear the AUTH client down again).
func TestUpdateAuthClientRecomputesEnforceActive(t *testing.T) {
	reset(t)
	useLocalLayer(t)
	if updateAuthClient() || fsEnforceOn.Load() {
		t.Error("fsEnforceOn should be false: no profile is in enforce mode with rules")
	}
	useRulesLayer(t)
	if !updateAuthClient() || !fsEnforceOn.Load() {
		t.Error("fsEnforceOn should be true: a profile is in enforce mode with a deny rule")
	}
	// Enforce mode without rules, and rules in shadow mode, do not count.
	useLayerJSON(t, `{"version":1,"profiles":[
		{"id":"editor","rules":[{"signing_id":"com.example.editor"}],"fs_enforcement_mode":"enforce"},
		{"id":"viewer","rules":[{"signing_id":"com.example.viewer"}],"fs_enforcement_mode":"shadow",
		 "fs_rules":[{"action":"deny","paths":["/etc/hosts"]}]}]}`)
	if updateAuthClient() || fsEnforceOn.Load() {
		t.Error("fsEnforceOn should flip back to false when the new layer drops enforcement")
	}
}

// AUTH refuses a local deny, reports it local-only, and the NOTIFY echo of
// the refused op is not reported again.
func TestLocalFsAuthDeny(t *testing.T) {
	reset(t)
	useRulesLayer(t)
	onExec(410, 1, editorID, 3, testUID, 0)
	key := testHome + "/.ssh/id_ed25519"

	if got := authFsAllow(410, 3, testUID, "unlink", key, "", 5000); got != 0 {
		t.Fatal("unlink of ~/.ssh allowed")
	}
	if got := authFsAllow(410, 3, testUID, "unlink", testHome+"/notes.txt", "", 5001); got != 1 {
		t.Fatal("unlink outside the rules denied")
	}
	const fread, fwrite = 0x1, 0x2
	if got := authOpenFlags(410, 3, testUID, key, fread, 5002); got != 0 {
		t.Fatalf("open read of ~/.ssh: flags %#x", got)
	}
	if got := authOpenFlags(410, 3, testUID, testHome+"/secrets/a", fread|fwrite, 5003); got != fread {
		t.Fatalf("O_RDWR of ~/secrets: flags %#x, want read only", got)
	}
	frames := drainFrames(t)
	if len(frames) != 3 {
		t.Fatalf("frames = %+v", frames)
	}
	for _, f := range frames {
		if f.Local == nil || f.Local.Result != engine.ResultDeny || f.Payload.Result != engine.ResultObserve {
			t.Fatalf("deny frame: %+v / %+v", f.Payload, f.Local)
		}
	}
	if frames[0].Local.Rule != "local:editor/fs/0" || frames[2].Local.Rule != "local:editor/fs/1" {
		t.Fatalf("rules: %q %q", frames[0].Local.Rule, frames[2].Local.Rule)
	}

	// The kernel echoes the refused unlink as a NOTIFY: swallowed.
	onFsEvent(410, "unlink", key, "", "", false, 5004, 3, testUID, 1, 0)
	if fr := drainFrames(t); len(fr) != 0 {
		t.Fatalf("echo reported: %+v", fr)
	}
	// A NOTIFY AUTH did not stop (no marker): deny_unenforceable, locally.
	onFsEvent(410, "unlink", key, "", "", false, 9000, 3, testUID, 1, 0)
	fr := drainFrames(t)
	if len(fr) != 1 || fr[0].Local == nil || fr[0].Local.Result != engine.ResultDenyUnenforceable || fr[0].Payload.Result != engine.ResultObserve {
		t.Fatalf("unenforceable: %+v", fr)
	}
}

// Shadow: no AUTH, the NOTIFY carries would_deny locally; the frame's own
// result stays observe.
func TestLocalFsShadow(t *testing.T) {
	reset(t)
	useRulesLayer(t)
	onExec(420, 1, viewerID, 3, testUID, 0)
	onFsEvent(420, "unlink", "/etc/hosts", "", "", false, 6000, 3, testUID, 1, 0)
	fr := drainFrames(t)
	if len(fr) != 1 || fr[0].Local == nil || fr[0].Local.Result != engine.ResultWouldDeny ||
		fr[0].Local.Rule != "local:viewer/fs/0" || fr[0].Payload.Result != engine.ResultObserve {
		t.Fatalf("shadow: %+v", fr)
	}
}
