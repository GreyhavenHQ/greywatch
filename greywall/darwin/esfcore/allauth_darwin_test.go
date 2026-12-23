package main

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The all-programs AUTH client's
// decisions, selection and reports.

// The all-programs AUTH client: an untracked process (default profile off)
// is refused and reported, with no echo marker; a tracked process is
// refused and reported, its NOTIFY echo swallowed; for a process the
// per-profile client selects, one of the two clients reports.
func TestAllAuthClientDecisions(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"default_profile":{"disabled":true},
		"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}],"fs_enforcement_mode":"enforce",
			"fs_rules":[{"action":"deny","paths":["~/secret"],"ops":["write"]}]},
			{"id":"viewer","rules":[{"path":"/bin/cat"}]}],
		"all_programs":{"fs_enforcement_mode":"enforce",
			"fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"],"except":[{"path":"/usr/bin/ssh"}]},
			            {"action":"deny","paths":["~/.zshrc"],"ops":["write","rename","delete"]}]}}`)
	updateAuthClient()
	const fread, fwrite = 0x1, 0x2
	key := testHome + "/.ssh/id_ed25519"
	vi := engine.Identity{Path: "/usr/bin/vi"}

	// Untracked (no profile owns vi).
	if got := allAuthOpen(700, 3, testUID, vi, key, fread|fwrite, 1000); got != fwrite {
		t.Fatalf("untracked read: flags %#x", got)
	}
	if got := allAuthOpen(700, 3, testUID, sshID, key, fread, 1001); got != fread {
		t.Fatalf("ssh excepted: flags %#x", got)
	}
	if got := allAuthFs(700, 3, testUID, vi, "rename", testHome+"/.zshrc.new", testHome+"/.zshrc", 1002); got != 0 {
		t.Fatal("rename onto ~/.zshrc allowed")
	}
	if got := allAuthFs(700, 3, testUID, vi, "unlink", testHome+"/notes", "", 1003); got != 1 {
		t.Fatal("unrelated unlink denied")
	}
	fr := drainFrames(t)
	if len(fr) != 2 || fr[0].Local.Rule != "local:all/fs/0" || fr[0].Payload.Access != "readwrite" ||
		fr[1].Local.Rule != "local:all/fs/1" || fr[1].Payload.TargetPath != testHome+"/.zshrc" {
		t.Fatalf("untracked frames %+v", fr)
	}
	for _, f := range fr {
		if f.Local.Profile != profile.DefaultID || f.Local.UID != testUID || f.Local.Result != engine.ResultDeny || f.Local.Exe != vi.Path {
			t.Fatalf("untracked tag %+v", f.Local)
		}
	}
	// The refused open of a sensitive path is echoed to the sensitive-read
	// client: not reported as a read.
	onSensitiveOpen(700, key, "readwrite", 3, testUID, vi, 1004, true, false)
	if fr := drainFrames(t); len(fr) != 0 {
		t.Fatalf("echo reported as a sensitive read: %+v", fr)
	}
	onSensitiveOpen(700, key, "read", 3, testUID, vi, 1500, true, false)
	if fr := drainFrames(t); len(fr) != 1 || !fr[0].Local.Sensitive {
		t.Fatalf("a later read: %+v", fr)
	}
	// An untracked process's refused rename also gets the marker (its echo
	// can arrive tracked: TestAllAuthEchoNewChild).
	if !consumeAuthDeny(700, "rename", testHome+"/.zshrc.new", testHome+"/.zshrc", 1005) {
		t.Fatal("no echo marker for an untracked process's refused rename")
	}

	// Tracked, not selected (viewer does not enforce): reported here, echo
	// swallowed on the NOTIFY side.
	onExec(710, 1, catID, 3, testUID, 0)
	if got := allAuthFs(710, 3, testUID, catID, "unlink", testHome+"/.zshrc", "", 2000); got != 0 {
		t.Fatal("tracked unlink allowed")
	}
	fr = drainFrames(t)
	if len(fr) != 1 || fr[0].Local.Profile != "viewer" || fr[0].Local.Rule != "local:all/fs/1" {
		t.Fatalf("tracked frames %+v", fr)
	}
	onFsEvent(710, "unlink", testHome+"/.zshrc", "", "", false, 2001, 3, testUID, 1, 0)
	if fr := drainFrames(t); len(fr) != 0 {
		t.Fatalf("echo reported: %+v", fr)
	}

	// Selected on the per-profile client: this client reports
	// every deny of its chain, whatever the Go tree says; the per-profile
	// client only refuses when the kernel asks this client too (a selected
	// path), and reports when it does not.
	onExec(720, 1, agentImg, 3, testUID, 0)
	setAllCover(allSelectionKeys(localLayers.AllFsBlockPrefixes()))
	t.Cleanup(func() { setAllCover(nil) })
	if got := allAuthOpen(720, 3, testUID, agentImg, key, fread, 3000); got != 0 {
		t.Fatalf("selected: flags %#x", got)
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Rule != "local:all/fs/0" || fr[0].Local.Profile != "agent" {
		t.Fatalf("all client report %+v", fr)
	}
	if got := authOpenFlags(720, 3, testUID, key, fread, 3000); got != 0 {
		t.Fatalf("per-profile client: flags %#x", got)
	}
	if fr := drainFrames(t); len(fr) != 0 {
		t.Fatalf("per-profile client reported a covered deny: %+v", fr)
	}
	// One echo marker: the NOTIFY copy is swallowed once.
	onFsEvent(720, "open", key, "", "read", false, 3001, 3, testUID, 1, 0)
	if consumeAuthDeny(720, "open", key, "", 3002) {
		t.Fatal("a second echo marker")
	}
	drainFrames(t)
	// The app chain's own deny is the per-profile client's to report.
	if got := authFsAllow(720, 3, testUID, "write", testHome+"/secret/x", "", 3100); got != 0 {
		t.Fatal("app chain deny allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Rule != "local:agent/fs/0" {
		t.Fatalf("app chain report %+v", fr)
	}
	// Not covered (the selection failed, or the client does not run): the
	// per-profile client reports the all-chain deny.
	setAllCover(nil)
	if got := authFsAllow(720, 3, testUID, "unlink", testHome+"/.zshrc", "", 3200); got != 0 {
		t.Fatal("uncovered all-chain deny allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Rule != "local:all/fs/1" {
		t.Fatalf("uncovered report %+v", fr)
	}
	consumeAuthDeny(720, "unlink", testHome+"/.zshrc", "", 3201)
	// Covered: the first of the two clients reports, the other
	// only refuses; one marker. Times past the coalescing window.
	setAllCover(allSelectionKeys(localLayers.AllFsBlockPrefixes()))
	if allAuthFs(720, 3, testUID, agentImg, "unlink", testHome+"/.zshrc", "", 9000) != 0 ||
		authFsAllow(720, 3, testUID, "unlink", testHome+"/.zshrc", "", 9000) != 0 {
		t.Fatal("covered all-chain deny allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Rule != "local:all/fs/1" {
		t.Fatalf("covered deny, all client first: %+v", fr)
	}
	if !consumeAuthDeny(720, "unlink", testHome+"/.zshrc", "", 9001) || consumeAuthDeny(720, "unlink", testHome+"/.zshrc", "", 9002) {
		t.Fatal("not one echo marker")
	}
	if authFsAllow(720, 3, testUID, "unlink", testHome+"/.zshrc", "", 15000) != 0 ||
		allAuthFs(720, 3, testUID, agentImg, "unlink", testHome+"/.zshrc", "", 15000) != 0 {
		t.Fatal("covered all-chain deny allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 {
		t.Fatalf("covered deny, per-profile client first: %+v", fr)
	}
	if !consumeAuthDeny(720, "unlink", testHome+"/.zshrc", "", 15001) || consumeAuthDeny(720, "unlink", testHome+"/.zshrc", "", 15002) {
		t.Fatal("not one echo marker")
	}
	// The all-programs client failed open (near its deadline, a truncated
	// path: it never decided): the per-profile client reports.
	if authFsAllow(720, 3, testUID, "unlink", testHome+"/.zshrc", "", 21000) != 0 {
		t.Fatal("covered all-chain deny allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Rule != "local:all/fs/1" ||
		!consumeAuthDeny(720, "unlink", testHome+"/.zshrc", "", 21001) {
		t.Fatalf("all client failed open: %+v", fr)
	}

	// An exec the all chain refuses is reported here even for a selected
	// process (the per-profile client never refuses an exec), unmarked.
	useLayerJSON(t, `{"version":1,"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}],"fs_enforcement_mode":"enforce",
			"fs_rules":[{"action":"deny","paths":["~/secret"],"ops":["write"]}]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/Downloads"],"ops":["exec"]}]}}`)
	if got := allAuthFs(720, 3, testUID, agentImg, "exec", testHome+"/Downloads/tool", "", 3500); got != 0 {
		t.Fatal("exec allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Payload.Op != "exec" || fr[0].Local.Rule != "local:all/fs/0" {
		t.Fatalf("exec report %+v", fr)
	}
	if consumeAuthDeny(720, "exec", testHome+"/Downloads/tool", "", 3501) {
		t.Fatal("exec marked")
	}

	// No layer for the uid, or the chain not in Block: allow.
	if got := allAuthOpen(730, 3, testUID+1, vi, key, fread, 4000); got != fread {
		t.Fatal("other uid refused")
	}
	if got := allAuthFs(730, 3, testUID+1, vi, "unlink", testHome+"/.zshrc", "", 4001); got != 1 {
		t.Fatal("other uid refused")
	}
}

// The selection: each Block prefix as a subtree, and its folder as an exact
// path unless a selected prefix covers it (ES TARGET_PREFIX: a string
// prefix).
func TestAllSelection(t *testing.T) {
	sub, lit := allSelection([]string{"/Users/dev/.zshrc", "/Users/dev/.ssh", "/Users/dev/Library/LaunchAgents", "/etc", "/Users/dev/.ssh2/x"})
	if !reflect.DeepEqual(sub, []string{"/Users/dev/.ssh", "/Users/dev/.ssh2/x", "/Users/dev/.zshrc", "/Users/dev/Library/LaunchAgents", "/etc"}) {
		t.Fatalf("subtrees %v", sub)
	}
	// "/Users/dev/.ssh2" starts with the selected "/Users/dev/.ssh": ES
	// selects it already (a string prefix).
	if !reflect.DeepEqual(lit, []string{"/", "/Users/dev", "/Users/dev/Library"}) {
		t.Fatalf("literals %v", lit)
	}
	// A prefix that is not a folder: its folder is the one
	// that holds the names it starts; a folder prefix with a slash is its
	// own folder.
	_, lit = allSelection([]string{"/private/etc/cron", "/Users/dev/Library/Group Containers/g/data/", "/Users/dev/.ssh"})
	if !reflect.DeepEqual(lit, []string{"/Users/dev", "/Users/dev/Library/Group Containers/g/data", "/private/etc"}) {
		t.Fatalf("string prefix literals %v", lit)
	}
	_, lit = allSelection([]string{"/a", "/a/b/c"})
	if !reflect.DeepEqual(lit, []string{"/"}) {
		t.Fatalf("covered folder selected: %v", lit)
	}
	add, del := selectionDiff(map[string]bool{"p:/a": true, "l:/": true}, allSelectionKeys([]string{"/a", "/b/c"}))
	if !reflect.DeepEqual(add, []string{"l:/b", "p:/b/c"}) || len(del) != 0 {
		t.Fatalf("diff add %v del %v", add, del)
	}
	add, del = selectionDiff(allSelectionKeys([]string{"/a"}), nil)
	if len(add) != 0 || !reflect.DeepEqual(del, []string{"l:/", "p:/a"}) {
		t.Fatalf("diff to none: add %v del %v", add, del)
	}
}

// The AUTH decision on its own: both sides of a rename and a link; the
// exec class; Watch-only rules never block; O_RDWR strips only the denied
// half.
func TestAllDecision(t *testing.T) {
	l := useLayerJSON(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[
		{"action":"deny","paths":["~/.zshrc"],"ops":["write","rename","create"]},
		{"action":"deny","paths":["~/Downloads"],"ops":["exec"]},
		{"action":"deny","paths":["~/.ssh"],"ops":["read"]},
		{"action":"deny","paths":["/**/.env"],"ops":["read"]}]}}`)
	vi := engine.Identity{Path: "/usr/bin/vi"}
	for _, c := range []struct {
		op, path, target string
		block            bool
	}{
		{"rename", testHome + "/.zshrc", testHome + "/x", true},
		{"rename", testHome + "/x", testHome + "/.zshrc", true},
		{"link", testHome + "/x", testHome + "/.zshrc", true},
		{"rename", testHome + "/x", testHome + "/y", false},
		{"exec", testHome + "/Downloads/tool", "", true},
		{"exec", "/bin/sh", testHome + "/Downloads/run.sh", true},
		{"exec", "/bin/sh", "", false},
		{"unlink", testHome + "/.zshrc", "", false},
	} {
		if d := allFsDecision(l, vi, c.op, c.path, c.target); d.Block != c.block {
			t.Errorf("%s %s -> %s: %+v", c.op, c.path, c.target, d)
		}
	}
	const fread, fwrite = 0x1, 0x2
	if got, rule := allOpenDecision(l, vi, testHome+"/.zshrc", fread|fwrite); got != fread || rule != "local:all/fs/0" {
		t.Fatalf("O_RDWR ~/.zshrc: %#x %q", got, rule)
	}
	if got, _ := allOpenDecision(l, vi, testHome+"/src/.env", fread); got != fread {
		t.Fatalf("Watch-only rule blocked: %#x", got)
	}
}

// The NOTIFY path's cost per event: a default-profile
// process's file events, with no all-programs chain and with the four
// presets in Block for all programs.
func BenchmarkOnFsEventAllChain(b *testing.B) {
	paths := []struct{ op, path, access string }{
		{"write", testHome + "/src/proj/main.go", ""},
		{"create", "/private/var/folders/xy/abc/T/tmp.123", ""},
		{"unlink", testHome + "/Library/Caches/com.example/blob", ""},
		{"write", testHome + "/Library/Application Support/Google/Chrome/Default/Cookies", ""},
		{"write", testHome + "/.zshrc", ""},
		{"write", testHome + "/src/proj/.env", ""},
		{"unlink", testHome + "/Documents/report.pdf", ""},
		{"rename", testHome + "/src/proj/a.tmp", ""},
	}
	for _, c := range []struct{ name, layer string }{
		{"no_all_chain", `{"version":1}`},
		{"all_4_presets", `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce",
			"fs_presets":["secrets","persistence","env_history","deletes"],"fs_preset_folders":["~/src"]}}`},
	} {
		b.Run(c.name, func(b *testing.B) {
			f, err := profile.Parse([]byte(c.layer))
			if err != nil {
				b.Fatal(err)
			}
			l, err := profile.Compile(f, profile.Options{Home: testHome})
			if err != nil {
				b.Fatal(err)
			}
			localLayers.Set(testUID, l)
			defer localLayers.Set(testUID, nil)
			treeMu.Lock()
			tree = map[int32]procInfo{}
			treeMu.Unlock()
			onExec(900, 1, catID, 3, testUID, 0)
			b.ReportAllocs()
			ts := int64(0)
			for i := 0; b.Loop(); i++ {
				p := paths[i%len(paths)]
				ts += coalesceWindowMs + 1
				target := ""
				if p.op == "rename" {
					target = testHome + "/src/proj/a.go"
				}
				onFsEvent(900, p.op, p.path, target, p.access, false, ts, 3, testUID, 1, 0)
				if i%1024 == 0 {
					bufMu.Lock()
					buf = buf[:0]
					bufMu.Unlock()
				}
			}
		})
	}
}

// A hard link, clone or copyfile of a read-denied file is a
// read of it (the new name gives the same data): refused on both AUTH
// clients and reported in Watch; a link of another file is not.
func TestLinkSourceIsARead(t *testing.T) {
	reset(t)
	l := useLayerJSON(t, rulesLayer)
	updateAuthClient()
	vi := engine.Identity{Path: "/usr/bin/vi"}
	key := testHome + "/.ssh/id_ed25519"
	if d := allFsDecision(l, vi, "link", key, "/tmp/k"); !d.Block || d.Ref("") != "local:all/fs/0" {
		t.Fatalf("all client: %+v", d)
	}
	if d := allFsDecision(l, sshID, "link", key, "/tmp/k"); d.Block {
		t.Fatalf("owner refused: %+v", d)
	}
	if d := allFsDecision(l, vi, "link", testHome+"/notes", "/tmp/k"); d.Block {
		t.Fatalf("other file refused: %+v", d)
	}
	// A rename is not a read (the rules decide it as a rename).
	if d := allFsDecision(l, vi, "rename", key, "/tmp/k"); d.Block {
		t.Fatalf("rename refused as a read: %+v", d)
	}
	// The per-profile client (the agent enforces): refused there too.
	onExec(740, 1, agentImg, 3, testUID, 0)
	if got := authFsAllow(740, 3, testUID, "link", key, "/tmp/k", 1000); got != 0 {
		t.Fatal("per-profile client allowed a clone of a read-denied key")
	}
	drainFrames(t)
	// Watch (NOTIFY): a default-profile process's clone is reported.
	useLayerJSON(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"shadow",
		"fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"]}]}}`)
	onExec(741, 1, vi, 3, testUID, 0)
	onFsEvent(741, "link", key, "/tmp/k", "", false, 2000, 3, testUID, 1, 0)
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Result != engine.ResultWouldDeny || fr[0].Local.Rule != "local:all/fs/0" {
		t.Fatalf("watch: %+v", fr)
	}
}

// The client is active only with a selected subtree; the cover
// is a string prefix, as ES TARGET_PREFIX.
func TestAllCover(t *testing.T) {
	setAllCover(nil)
	if allActive.Load() || allCovers("/x") {
		t.Fatal("no selection: active")
	}
	setAllCover(map[string]bool{"l:/private/etc": true})
	if allActive.Load() {
		t.Fatal("only a folder selected: active")
	}
	setAllCover(map[string]bool{"p:/private/etc/cron": true, "l:/private/etc": true, "p:/Users/dev/.ssh": true}, "p:/Users/dev/.ssh")
	t.Cleanup(func() { setAllCover(nil) })
	if !allActive.Load() || !allCovers("/private/etc/crontab") || !allCovers("", "/private/etc/cron.d/x") {
		t.Fatal("string prefix not covered")
	}
	if allCovers("/private/etc/hosts") || allCovers("/Users/dev/.ssh/id") {
		t.Fatal("uncovered or dropped path covered")
	}
}

// The sensitive-read client takes an echo marker only for an
// open the rules refuse with that access: a read after a refused write is
// reported, the refused open's echo is not.
func TestSensitiveEchoNeedsDeniedAccess(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"default_profile":{"disabled":true},"all_programs":{"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/.aws"],"ops":["write"]}]}}`)
	const fread, fwrite = 0x1, 0x2
	vi := engine.Identity{Path: "/usr/bin/vi"}
	creds := testHome + "/.aws/credentials"
	if got := allAuthOpen(750, 3, testUID, vi, creds, fread|fwrite, 1000); got != fread {
		t.Fatalf("flags %#x", got)
	}
	drainFrames(t)
	onSensitiveOpen(750, creds, "read", 3, testUID, vi, 1001, true, false)
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Payload.Access != "read" {
		t.Fatalf("a real read was taken for the echo: %+v", fr)
	}
	onSensitiveOpen(750, creds, "readwrite", 3, testUID, vi, 1002, true, false)
	if fr := drainFrames(t); len(fr) != 0 {
		t.Fatalf("echo reported: %+v", fr)
	}
}

// A tracked process no local profile owns reports as the
// default profile, not as the profile of its tracked root.
func TestUnownedTrackedReportsAsDefault(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"default_profile":{"disabled":true},
		"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/.zshrc"],"ops":["write"]}]}}`)
	treeMu.Lock()
	tree[760] = procInfo{identity: agentImg, self: catID, uid: testUID, pidversion: 3}
	treeMu.Unlock()
	if got := allAuthFs(760, 3, testUID, catID, "truncate", testHome+"/.zshrc", "", 1000); got != 0 {
		t.Fatal("allowed")
	}
	if fr := drainFrames(t); len(fr) != 1 || fr[0].Local.Profile != profile.DefaultID {
		t.Fatalf("tag %+v", fr)
	}
}

// The host app (its exact executable
// path, team id and signing id) is exempt from every local file rule on
// all clients, also from a deny on the folder of the layer file; a binary
// whose path only starts with it is not, and neither is
// another program put at its path.
func TestHostAppExempt(t *testing.T) {
	reset(t)
	const host = "/Applications/Greywatch.app/Contents/MacOS/Greywatch"
	noteHostApp(hostApp{path: host, teamID: "T", signingID: "co.greywatch.app"})
	t.Cleanup(func() { hostApps.Store(nil) })
	dir := testHome + "/Library/Group Containers/group.co.greywatch/data"
	useLayerJSON(t, `{"version":1,"profiles":[{"id":"gw","rules":[{"path":"`+host+`"}],"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/Library/Group Containers/group.co.greywatch/data"],"ops":["write","create","delete","rename","setattr"]}]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[
		{"action":"deny","paths":["~/Library/Group Containers/group.co.greywatch/data"],"ops":["write","create","delete","rename","setattr"]}]}}`)
	updateAuthClient()
	hostID := engine.Identity{Path: host, TeamID: "T", SigningID: "co.greywatch.app"}
	fake := engine.Identity{Path: host + "X"}
	const fwrite = 0x2
	layer := dir + "/local-layer.json"
	if got := allAuthFs(800, 3, testUID, hostID, "rename", dir+"/.tmp-1", layer, 1000); got != 1 {
		t.Fatal("all client refused the host")
	}
	if got := allAuthOpen(800, 3, testUID, hostID, layer, fwrite, 1001); got != fwrite {
		t.Fatal("all client stripped the host's write")
	}
	if got := allAuthFs(801, 3, testUID, fake, "rename", dir+"/.tmp-1", layer, 1002); got != 0 {
		t.Fatal("a look-alike path was exempt")
	}
	for _, other := range []engine.Identity{
		{Path: host}, // ad hoc: no team
		{Path: host, TeamID: "OTHER", SigningID: "co.greywatch.app"}, // another team
		{Path: host, TeamID: "T", SigningID: "com.example.agent"},    // our team, another program
	} {
		if got := allAuthFs(803, 3, testUID, other, "rename", dir+"/.tmp-1", layer, 1002); got != 0 {
			t.Fatalf("a program at the host's path was exempt: %+v", other)
		}
	}
	drainFrames(t)
	// The per-profile client (the host's own profile enforces) and NOTIFY.
	if !onExec(802, 1, hostID, 3, testUID, 0) {
		t.Fatal("host not selected")
	}
	if got := authFsAllow(802, 3, testUID, "rename", dir+"/.tmp-1", layer, 1003); got != 1 {
		t.Fatal("per-profile client refused the host")
	}
	if got := authOpenFlags(802, 3, testUID, layer, fwrite, 1004); got != fwrite {
		t.Fatal("per-profile client stripped the host's write")
	}
	onFsEvent(802, "write", layer, "", "", false, 1005, 3, testUID, 1, 0)
	for _, f := range drainFrames(t) {
		if f.Local != nil && f.Local.Result != "" {
			t.Fatalf("host reported with a rule outcome: %+v", f.Local)
		}
	}
	// The folder is selected on the all client (a subtree, and its parent).
	sub, lit := allSelection(localLayers.AllFsBlockPrefixes())
	if !reflect.DeepEqual(sub, []string{dir}) || !reflect.DeepEqual(lit, []string{testHome + "/Library/Group Containers/group.co.greywatch"}) {
		t.Fatalf("selection %v %v", sub, lit)
	}
}

// The host's identity needs all three parts; the list is
// bounded and has no duplicates.
func TestNoteHostApp(t *testing.T) {
	t.Cleanup(func() { hostApps.Store(nil) })
	hostApps.Store(nil)
	for _, h := range []hostApp{{"", "T", "s"}, {"/a", "", "s"}, {"/a", "T", ""}} {
		if noteHostApp(h) {
			t.Fatalf("partial identity recorded: %+v", h)
		}
	}
	if isHostApp(engine.Identity{Path: "/a"}) {
		t.Fatal("empty list")
	}
	for i := 0; i < 20; i++ {
		noteHostApp(hostApp{"/a", "T", "s"})
	}
	if n := len(*hostApps.Load()); n != 1 {
		t.Fatalf("duplicates: %d", n)
	}
	for i := 0; i < 20; i++ {
		noteHostApp(hostApp{"/a" + string(rune('a'+i)), "T", "s"})
	}
	if n := len(*hostApps.Load()); n != 16 {
		t.Fatalf("bound: %d", n)
	}
	if !isHostApp(engine.Identity{Path: "/a", TeamID: "T", SigningID: "s", CDHash: "any"}) {
		t.Fatal("host not matched")
	}
}

// The host app's push names the layer folder and the host's
// signed identity; the built-in rule lets that identity (team id and
// signing id, any path) change the folder and refuses every other
// program. The container folder's exact-name rule (core: a one-name glob
// such as `group.co.greywatc[h]`) is a string prefix, so a rename or
// delete of the container itself is asked, and its parent folder is
// selected as an exact path.
func TestHostAppPushExceptAndContainer(t *testing.T) {
	reset(t)
	t.Cleanup(func() { localLayers.Set(testUID, nil); updateAuthClient() })
	dir := testHome + "/Library/Group Containers/group.co.greywatch/data"
	push := `{"uid":` + strconv.Itoa(int(testUID)) + `,"home":"` + testHome + `","layer_dir":"` + dir + `",
		"host_app":[{"team_id":"J3637Z43TR","signing_id":"co.greywatch.app"}],
		"file":{"version":1,"all_programs":{"fs_enforcement_mode":"enforce",
			"fs_rules":[{"action":"deny","paths":["~/.zshrc"],"ops":["write"]}]}}}`
	if _, err := localLayers.Apply([]byte(push)); err != nil {
		t.Fatal(err)
	}
	host := engine.Identity{Path: "/Applications/Greywatch.app/Contents/MacOS/Greywatch", TeamID: "J3637Z43TR", SigningID: "co.greywatch.app"}
	other := engine.Identity{Path: host.Path, TeamID: "J3637Z43TR", SigningID: "co.greywatch.helper"}
	layer := dir + "/local-layer.json"
	if got := allAuthFs(810, 3, testUID, host, "rename", dir+"/.tmp-1", layer, 1000); got != 1 {
		t.Fatal("the built-in rule refused the host app")
	}
	if got := allAuthFs(811, 3, testUID, other, "rename", dir+"/.tmp-1", layer, 1001); got != 0 {
		t.Fatal("the built-in rule let another program of the team change the folder")
	}
	drainFrames(t)

	// The store is closed to reads for every program but the host app: an
	// open for read (a file, a folder listing), the read bit of a read and
	// write open, and a clone or link of a store file to another place.
	// The CA files next to the store stay open.
	const fread, fwrite = 0x1, 0x2
	sqlite := engine.Identity{Path: "/usr/bin/sqlite3", SigningID: "com.apple.sqlite3"}
	db := dir + "/local/days/2026-12-11/net.db"
	for _, p := range []string{db, dir + "/local/meta.db", dir + "/local", dir + "/local/days"} {
		if got := allAuthOpen(820, 3, testUID, sqlite, p, fread, 2000); got != 0 {
			t.Errorf("sqlite3 opened %s for read", p)
		}
		if got := allAuthOpen(810, 3, testUID, host, p, fread, 2000); got != fread {
			t.Errorf("the host app could not read %s", p)
		}
	}
	if got := allAuthOpen(820, 3, testUID, sqlite, db, fread|fwrite, 2001); got != 0 {
		t.Errorf("a read and write open of the store kept flags %#x", got)
	}
	if got := allAuthOpen(811, 3, testUID, other, db, fread, 2002); got != 0 {
		t.Error("another program of the team read the store")
	}
	if got := allAuthFs(820, 3, testUID, sqlite, "link", db, "/tmp/net.db", 2003); got != 0 {
		t.Error("a clone of a store file to another folder was allowed")
	}
	for _, p := range []string{dir + "/mitm-ca.crt", dir + "/ca-bundle.pem", dir + "/ca-env.sh"} {
		if got := allAuthOpen(820, 3, testUID, sqlite, p, fread, 2004); got != fread {
			t.Errorf("%s is not readable", p)
		}
	}
	// A deny is reported with the third rule's ref.
	var refs []string
	for _, f := range drainFrames(t) {
		if f.Local != nil && f.Payload.Path == db && f.Payload.Op == "open" && f.Payload.Access == "read" {
			refs = append(refs, f.Local.Rule)
		}
	}
	if len(refs) == 0 {
		t.Error("the refused read was not reported")
	}
	for _, r := range refs {
		if !strings.Contains(r, "local:all/fs/2") {
			t.Errorf("rule of the refused read: %s", r)
		}
	}

	container := testHome + "/Library/Group Containers/group.co.greywatc"
	sub, lit := allSelection([]string{container, dir})
	if !reflect.DeepEqual(lit, []string{testHome + "/Library/Group Containers"}) {
		t.Fatalf("parent literal %v (subtrees %v)", lit, sub)
	}
	setAllCover(allSelectionKeys([]string{container, dir}))
	t.Cleanup(func() { setAllCover(nil) })
	if !allCovers(testHome+"/Library/Group Containers/group.co.greywatch", "/tmp/x") ||
		!allCovers("/tmp/x", testHome+"/Library/Group Containers/group.co.greywatch") {
		t.Fatal("a rename of the container is not asked")
	}
}

// The sensitive-read client looks the echo marker up before it
// evaluates the rules: an open with no marker costs no rule evaluation;
// with a marker, the rules decide whether it is consumed.
func TestOpenEchoMarkerFirst(t *testing.T) {
	reset(t)
	calls := 0
	blocks := func(b bool) func() bool { return func() bool { calls++; return b } }
	if isOpenEcho(900, "/x", 1000, blocks(true)) || calls != 0 {
		t.Fatalf("no marker: echo or rules evaluated (%d)", calls)
	}
	markAuthDeny(900, "open", "/x", "", 1000)
	if !hasAuthDeny(900, "open", "/x", "", 1001) || hasAuthDeny(900, "open", "/x", "", 2500) {
		t.Fatal("hasAuthDeny window")
	}
	if isOpenEcho(900, "/x", 1001, blocks(false)) || calls != 1 {
		t.Fatalf("allowed access took the marker (%d)", calls)
	}
	if !isOpenEcho(900, "/x", 1002, blocks(true)) || calls != 2 {
		t.Fatalf("echo not taken (%d)", calls)
	}
	if hasAuthDeny(900, "open", "/x", "", 1003) {
		t.Fatal("marker not consumed")
	}
}

// An O_RDWR open the profile's chain refuses for write and
// the all-programs chain for read reports both rules, whichever client
// decides first, with one echo marker; with the all-programs client
// failed open, the per-profile client reports both. A rename whose one
// side the profile refuses and other side all programs refuse, likewise.
func TestBothChainsReported(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"profiles":[{"id":"agent","rules":[{"signing_id":"com.example.agent"}],"fs_enforcement_mode":"enforce",
			"fs_rules":[{"action":"deny","paths":["~/proj/db"],"ops":["write","rename"]}]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/proj"],"ops":["read","rename"]}]}}`)
	onExec(730, 1, agentImg, 3, testUID, 0)
	setAllCover(allSelectionKeys(localLayers.AllFsBlockPrefixes()))
	t.Cleanup(func() { setAllCover(nil) })
	const fread, fwrite = 0x1, 0x2
	db := testHome + "/proj/db"
	rules := func(fr []endpointwire.FsEventFrame) map[string]bool {
		out := map[string]bool{}
		for _, f := range fr {
			out[f.Local.Rule] = true
		}
		return out
	}
	want := map[string]bool{"local:agent/fs/0": true, "local:all/fs/0": true}
	for i, perProfileFirst := range []bool{true, false} {
		ts := int64(10000 * (i + 1))
		if perProfileFirst {
			authOpenFlags(730, 3, testUID, db, fread|fwrite, ts)
			allAuthOpen(730, 3, testUID, agentImg, db, fread|fwrite, ts)
		} else {
			allAuthOpen(730, 3, testUID, agentImg, db, fread|fwrite, ts)
			authOpenFlags(730, 3, testUID, db, fread|fwrite, ts)
		}
		if fr := drainFrames(t); len(fr) != 2 || !reflect.DeepEqual(rules(fr), want) {
			t.Fatalf("per-profile first %v: %+v", perProfileFirst, fr)
		}
		if !consumeAuthDeny(730, "open", db, "", ts+1) || consumeAuthDeny(730, "open", db, "", ts+2) {
			t.Fatalf("per-profile first %v: not one marker", perProfileFirst)
		}
	}
	// The all-programs client failed open.
	if got := authOpenFlags(730, 3, testUID, db, fread|fwrite, 30000); got != 0 {
		t.Fatalf("flags %#x", got)
	}
	if fr := drainFrames(t); len(fr) != 2 || !reflect.DeepEqual(rules(fr), want) {
		t.Fatalf("all client failed open: %+v", fr)
	}
	// A rename from ~/x into ~/proj/db: the target is refused by both
	// chains' rename rules (a tie: the profile's), the all-chain rule is
	// still reported.
	authFsAllow(730, 3, testUID, "rename", testHome+"/x", db, 40000)
	allAuthFs(730, 3, testUID, agentImg, "rename", testHome+"/x", db, 40000)
	if fr := drainFrames(t); len(fr) != 2 || !reflect.DeepEqual(rules(fr), want) {
		t.Fatalf("rename: %+v", fr)
	}
}

// Claims pair across the two clients only, within the
// window, oldest first; an unpaired claim expires.
func TestClaimAllReport(t *testing.T) {
	reset(t)
	k := claimKey(1, "unlink", "/a", "", "")
	for range 2 {
		if !claimAllReport(claimProfile, k, 1000) {
			t.Fatal("same client paired with itself")
		}
	}
	for range 2 {
		if claimAllReport(claimAll, k, 1001) {
			t.Fatal("the second client reported")
		}
	}
	if !claimAllReport(claimAll, k, 1002) {
		t.Fatal("no claim left, yet not reported")
	}
	if !claimAllReport(claimProfile, k, 2500) {
		t.Fatal("paired with an expired claim")
	}
	if !claimAllReport(claimAll, claimKey(1, "unlink", "/b", "", ""), 2500) {
		t.Fatal("another key paired")
	}
}

// Device test 2026-11-27: `mv ~/.ssh/id_x /tmp/k` from zsh was refused by
// the all-programs client before the main client had the child's fork
// (untracked there), then the NOTIFY echo arrived for the tracked child
// (still zsh's image): one deny row must not get a deny_unenforceable twin.
func TestAllAuthEchoNewChild(t *testing.T) {
	reset(t)
	useLayerJSON(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}}`)
	updateAuthClient()
	key := testHome + "/.ssh/id_greywatch_test"
	mv := engine.Identity{SigningID: "com.apple.mv", Path: "/bin/mv"}
	zsh := engine.Identity{SigningID: "com.apple.zsh", Path: "/bin/zsh"}
	for i, c := range []struct{ op, target string }{{"rename", "/private/tmp/k3"}, {"link", "/private/tmp/k2"}} {
		pid := int32(780 + i)
		if got := allAuthFs(pid, 3, testUID, mv, c.op, key, c.target, int64(3000+i)); got != 0 {
			t.Fatalf("%s allowed", c.op)
		}
		onExec(pid, 1, zsh, 3, testUID, 0) // the fork lands after the AUTH answer
		onFsEvent(pid, c.op, key, c.target, "", false, int64(3000+i), 3, testUID, 1, 0)
		fr := drainFrames(t)
		if len(fr) != 1 || fr[0].Local == nil || fr[0].Local.Result != engine.ResultDeny {
			t.Fatalf("%s: frames = %+v", c.op, fr)
		}
	}
}
