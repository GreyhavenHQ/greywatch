package main

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// Layers for tests of which rule a frame names.
const (
	// read and write on one path denied by two rules.
	rwRulesLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[
			{"action":"deny","paths":["/home/u/.ssh"],"ops":["read"]},
			{"action":"deny","paths":["/home/u/.ssh"],"ops":["write"]}]}]}`
	// read allowed, then write denied, on one path (first match per class).
	allowReadDenyWriteLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[
			{"action":"allow","paths":["/home/u/notes"],"ops":["read"]},
			{"action":"deny","paths":["/home/u/notes"]}]}]}`
	// rename/link: source and destination under different rules.
	renameRulesLayer = `{"version":1,"default_profile":{"disabled":true},"profiles":[{
		"id":"agent","name":"agent","rules":[{"signing_id":"com.test.agent"}],
		"monitor_paths":["/workspace"],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[
			{"action":"deny","paths":["/home/u/src"],"ops":["rename","create"]},
			{"action":"deny","paths":["/home/u/docs"],"ops":["rename","create"]}]}]}`
)

// An AUTH_OPEN names the rule of the first bit it strips: read before write.
func TestAuthOpenFlags_NamesFirstStrippedRule(t *testing.T) {
	reset(t)
	useLayerJSON(t, rwRulesLayer)
	onExec(42, 0, agentID, 1, testUID, 0)
	const fread, fwrite = 0x1, 0x2
	ts := int64(1_757_000_100_000)
	for _, c := range []struct {
		flags uint32
		ref   string
	}{
		{fread | fwrite, "local:agent/fs/0"},
		{fwrite, "local:agent/fs/1"},
		{fread, "local:agent/fs/0"},
	} {
		if got := authOpenFlags(42, 0, testUID, "/home/u/.ssh/id_rsa", c.flags, ts); got != 0 {
			t.Fatalf("flags %#x: allowed %#x, want 0", c.flags, got)
		}
		ts += 10_000 // past the coalesce window
		frames := drainFrames(t)
		if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Rule != c.ref || frames[0].Local.Result != engine.ResultDeny {
			t.Fatalf("flags %#x: frames %+v, want one naming %s", c.flags, frames, c.ref)
		}
	}
}

// The readwrite split of localFsRule: an allow that ends the read half's
// chain must not hide the write half's deny, and the result names the deny's
// rule.
func TestLocalFsRule_ReadwriteSplitNamesStrongerHalf(t *testing.T) {
	reset(t)
	useLayerJSON(t, allowReadDenyWriteLayer)
	onExec(42, 0, agentID, 1, testUID, 0)
	pi := treeEntry(t, 42)
	d := localFsRule(pi, "/home/u/notes/a.txt", "", "open", "readwrite")
	if !d.Block || d.Result != engine.ResultDeny || d.Ref(pi.local) != "local:agent/fs/1" {
		t.Fatalf("readwrite = %+v, want the write half's deny by local:agent/fs/1", d)
	}
	d = localFsRule(pi, "/home/u/notes/a.txt", "", "open", "read")
	if d.Block || d.Result != engine.ResultAllow || d.Ref(pi.local) != "local:agent/fs/0" {
		t.Fatalf("read = %+v, want the allow by local:agent/fs/0", d)
	}
}

// A rename or link is denied on either side, and the frame names the rule of
// the side that denied it: the source first, else the destination.
func TestAuthFsAllow_RenameNamesTheDenyingSide(t *testing.T) {
	reset(t)
	useLayerJSON(t, renameRulesLayer)
	onExec(42, 0, agentID, 1, testUID, 0)
	ts := int64(1_757_000_200_000)
	for _, c := range []struct {
		op, path, target, ref string
	}{
		{"rename", "/tmp/x", "/home/u/docs/f", "local:agent/fs/1"},        // destination denied
		{"rename", "/home/u/src/a", "/home/u/docs/f", "local:agent/fs/0"}, // both: the source's rule
		{"link", "/tmp/y", "/home/u/docs/g", "local:agent/fs/1"},
	} {
		if got := authFsAllow(42, 0, testUID, c.op, c.path, c.target, ts); got != 0 {
			t.Fatalf("%s %s -> %s allowed", c.op, c.path, c.target)
		}
		ts += 10_000
		frames := drainFrames(t)
		if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Rule != c.ref || frames[0].Local.Result != engine.ResultDeny {
			t.Fatalf("%s %s -> %s: frames %+v, want one naming %s", c.op, c.path, c.target, frames, c.ref)
		}
	}
}
