package main

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// File rules in capture: the process's own
// identity, a child's profile, and the all-programs chain on the NOTIFY and
// per-profile AUTH paths.

// useLayerJSON installs a compiled layer for testUID.
func useLayerJSON(t *testing.T, src string) *profile.Layer {
	t.Helper()
	f, err := profile.Parse([]byte(src))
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
	return l
}

var (
	agentImg = engine.Identity{SigningID: "com.example.agent", Path: "/usr/local/bin/agent"}
	shID     = engine.Identity{SigningID: "com.apple.sh", Path: "/bin/sh"}
	sshID    = engine.Identity{SigningID: "com.apple.openssh", Path: "/usr/bin/ssh"}
	catID    = engine.Identity{SigningID: "com.apple.cat", Path: "/bin/cat"}
)

// The agent profile enforces its own rules; the all-programs chain blocks
// reads of ~/.ssh except for ssh and changes to ~/.zshrc, and watches
// writes of .env files (no usable prefix). The default profile is on.
const rulesLayer = `{"version":1,
	"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}],"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/secret"],"ops":["write"]}]}],
	"all_programs":{"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"],"except":[{"path":"/usr/bin/ssh"}]},
		            {"action":"deny","paths":["~/.zshrc"],"ops":["write","rename","delete"]},
		            {"action":"deny","paths":["/**/.env"],"ops":["write"]}]}}`

func treeEntry(t *testing.T, pid int32) procInfo {
	t.Helper()
	treeMu.Lock()
	defer treeMu.Unlock()
	pi, ok := tree[pid]
	if !ok {
		t.Fatalf("pid %d not tracked", pid)
	}
	return pi
}

// A child of a user profile's process that execs an image no user profile
// owns keeps the profile even with the default profile on (it used to move
// to the default profile): its rules, AUTH selection and scope follow it.
func TestLocalChildKeepsProfile(t *testing.T) {
	reset(t)
	useLayerJSON(t, rulesLayer)
	updateAuthClient()
	if !onExec(500, 1, agentImg, 3, testUID, 0) {
		t.Fatal("enforcing agent not selected")
	}
	onFork(501, 500, 4, testUID, 3)
	if !onExec(501, 500, shID, 5, testUID, 4) {
		t.Fatal("the agent's shell child is not selected on AUTH")
	}
	pi := treeEntry(t, 501)
	if pi.local != "agent" || pi.localID != agentImg || pi.self != shID || pi.identity != agentImg {
		t.Fatalf("child entry %+v", pi)
	}
	// The agent's rule reaches the child.
	if got := authFsAllow(501, 5, testUID, "truncate", testHome+"/secret/a", "", 1000); got != 0 {
		t.Fatal("child write to ~/secret allowed")
	}
	fr := drainFrames(t)
	if len(fr) != 1 || fr[0].Local.Rule != "local:agent/fs/0" || fr[0].Local.Profile != "agent" {
		t.Fatalf("child deny %+v", fr)
	}
	// Another user profile's image takes the process.
	useLayerJSON(t, `{"version":1,"profiles":[
		{"id":"agent","rules":[{"signing_id":"com.example.agent"}]},
		{"id":"shell","rules":[{"path":"/bin/zsh"}]}]}`)
	zsh := engine.Identity{Path: "/bin/zsh"}
	onExec(501, 500, zsh, 6, testUID, 4)
	if pi := treeEntry(t, 501); pi.local != "shell" || pi.localID != zsh {
		t.Fatalf("user-owned image: %+v", pi)
	}
	// An unrelated process gets the default profile.
	onExec(600, 1, catID, 3, testUID, 0)
	if pi := treeEntry(t, 600); pi.local != profile.DefaultID || pi.self != catID {
		t.Fatalf("default: %+v", pi)
	}
}

// A profile that no longer owns the inherited identity (the file changed
// and the tree is re-seeded) gives way to the image's own profile.
func TestLocalChildStaleProfile(t *testing.T) {
	reset(t)
	useLayerJSON(t, rulesLayer)
	onExec(510, 1, agentImg, 3, testUID, 0)
	onFork(511, 510, 4, testUID, 3)
	onExec(511, 510, shID, 5, testUID, 4)
	useLayerJSON(t, `{"version":1}`)      // the agent profile is gone
	onExec(511, 510, shID, 0, testUID, 0) // re-seed walk
	if pi := treeEntry(t, 511); pi.local != profile.DefaultID || pi.localID != shID {
		t.Fatalf("stale: %+v", pi)
	}
}

// except matches the process's OWN identity: ssh run by the agent reads
// the key; the agent's cat child does not (it inherited the agent's
// identity for app matching, not for the rules).
func TestLocalExceptOnOwnIdentity(t *testing.T) {
	reset(t)
	useLayerJSON(t, rulesLayer)
	updateAuthClient()
	onExec(520, 1, agentImg, 3, testUID, 0)
	onFork(521, 520, 4, testUID, 3)
	onExec(521, 520, sshID, 5, testUID, 4)
	onFork(522, 520, 6, testUID, 3)
	onExec(522, 520, catID, 7, testUID, 6)
	key := testHome + "/.ssh/id_ed25519"
	const fread = 0x1
	if got := authOpenFlags(521, 5, testUID, key, fread, 1000); got != fread {
		t.Fatalf("ssh read of its key: flags %#x", got)
	}
	if got := authOpenFlags(522, 7, testUID, key, fread, 1001); got != 0 {
		t.Fatalf("cat read of the key: flags %#x", got)
	}
	fr := drainFrames(t)
	if len(fr) != 1 || fr[0].Local == nil || fr[0].Local.Rule != "local:all/fs/0" || fr[0].Local.Result != engine.ResultDeny ||
		fr[0].Local.Profile != "agent" {
		t.Fatalf("deny frames %+v", fr)
	}
}

// NOTIFY: the all-programs chain applies to the default profile's
// processes; a rule without a usable prefix is Watch (would_deny), one
// with a prefix that AUTH did not stop is deny_unenforceable.
func TestLocalAllChainNotify(t *testing.T) {
	reset(t)
	useLayerJSON(t, rulesLayer)
	onExec(530, 1, catID, 3, testUID, 0)
	onFsEvent(530, "write", testHome+"/src/.env", "", "", false, 1000, 3, testUID, 1, 0)
	onFsEvent(530, "write", testHome+"/.zshrc", "", "", false, 1001, 3, testUID, 1, 0)
	// A rename into the protected file: the destination side decides.
	onFsEvent(530, "rename", testHome+"/.zshrc.tmp", testHome+"/.zshrc", "", false, 1002, 3, testUID, 1, 0)
	fr := drainFrames(t)
	want := []struct{ result, rule string }{
		{engine.ResultWouldDeny, "local:all/fs/2"},
		{engine.ResultDenyUnenforceable, "local:all/fs/1"},
		{engine.ResultDenyUnenforceable, "local:all/fs/1"},
	}
	if len(fr) != len(want) {
		t.Fatalf("frames %+v", fr)
	}
	for i, w := range want {
		if fr[i].Local == nil || fr[i].Local.Result != w.result || fr[i].Local.Rule != w.rule || fr[i].Local.Profile != profile.DefaultID {
			t.Fatalf("frame %d: %+v", i, fr[i].Local)
		}
	}
}
