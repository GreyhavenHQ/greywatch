package profile

import (
	"path"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
)

// One source of truth: every filecat pattern of a preset's categories is in
// the preset (Keychains and Mail are in none).
func TestPresetsCoverFilecat(t *testing.T) {
	paths := func(id string) map[string]bool {
		rules, err := ExpandPreset(id, PresetOptions{Folders: []string{"~/src"}})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, r := range rules {
			for _, p := range r.Paths {
				if r.Action == engine.ActionDeny {
					m[p] = true
				}
			}
		}
		return m
	}
	want := map[string][]string{
		PresetSecrets:     {filecat.SSH, filecat.GPG, filecat.Credentials, filecat.Browser, filecat.Passwords},
		PresetPersistence: {filecat.Persistence},
		PresetEnvHistory:  {filecat.History},
	}
	for preset, cats := range want {
		got := paths(preset)
		for _, c := range cats {
			for _, p := range filecat.Patterns(c) {
				if !got[enginePath(p)] {
					t.Errorf("%s: %s pattern %q (%q) missing", preset, c, p, enginePath(p))
				}
			}
		}
	}
	for _, preset := range PresetOrder {
		got := paths(preset)
		for _, c := range []string{filecat.Keychains, filecat.Mail} {
			for _, p := range filecat.Patterns(c) {
				if got[enginePath(p)] {
					t.Errorf("%s has %s pattern %q", preset, c, p)
				}
			}
		}
	}
	// Each secrets path is in exactly one owner group.
	seen := map[string]int{}
	for _, g := range secretGroups() {
		for _, p := range g.paths {
			seen[p]++
		}
	}
	for p, n := range seen {
		if n != 1 {
			t.Errorf("%q is in %d owner groups", p, n)
		}
	}
	for _, ps := range Presets() {
		if ps.Label == "" || ps.Description == "" || len(ps.Rules) == 0 {
			t.Errorf("preset %+v", ps)
		}
		if err := validateFsRules(ps.ID, ps.Rules, true); err != nil {
			t.Errorf("preset %s: %v", ps.ID, err)
		}
	}
	if _, err := ExpandPreset(PresetDeletes, PresetOptions{}); err != ErrDeletesNoFolders {
		t.Fatalf("deletes without folders: %v", err)
	}
}

var (
	sshBin   = engine.Identity{Path: "/usr/bin/ssh", SigningID: "com.apple.ssh"}
	catBin   = engine.Identity{Path: "/bin/cat", SigningID: "com.apple.cat"}
	zshBin   = engine.Identity{Path: "/bin/zsh", SigningID: "com.apple.zsh"}
	chrome   = engine.Identity{Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", SigningID: "com.google.Chrome", TeamID: "EQHXZ8M8AV"}
	fakeSafe = engine.Identity{Path: "/tmp/Safari", SigningID: "com.apple.Safari"} // ad-hoc signed with Apple's id
)

// A per-app card: presets with owner exceptions and the agent's own files.
func TestAppPresets(t *testing.T) {
	// The fixtures are macOS identities: use the macOS owner table on every
	// OS (another table blocks the owners).
	defer func(o string) { ownerOS = o }(ownerOS)
	ownerOS = "darwin"
	l := mustLayer(t, `{"version":1,"profiles":[
		{"id":"claude","rules":[{"signing_id":"com.anthropic.claude-code"}],"fs_enforcement_mode":"enforce",
		 "fs_presets":["deletes","secrets","env_history","persistence"],"fs_preset_folders":["~/src"],
		 "fs_rules":[{"action":"allow","paths":["~/.aws/config"],"ops":["read"]}]}]}`)
	if !l.FsEnforcing("claude") || !l.AnyFsEnforcing() || l.AllFsEnforcing() {
		t.Fatal("enforcing")
	}
	cases := []struct {
		id         engine.Identity
		path, op   string
		access     string
		block      bool
		result     string
		chainIndex int // -1: any
	}{
		{catBin, home + "/.ssh/id_ed25519", "open", "read", true, engine.ResultDeny, -1},
		{sshBin, home + "/.ssh/id_ed25519", "open", "read", false, engine.ResultObserve, -1}, // owner
		{catBin, home + "/.ssh/id_ed25519.pub", "open", "read", false, engine.ResultAllow, -1},
		{catBin, home + "/.claude/.credentials.json", "open", "read", false, engine.ResultAllow, -1}, // its own
		{catBin, home + "/.codex/auth.json", "open", "read", true, engine.ResultDeny, -1},
		{catBin, home + "/.aws/config", "open", "read", false, engine.ResultAllow, 0}, // custom first
		{catBin, home + "/.aws/credentials", "open", "read", true, engine.ResultDeny, -1},
		{catBin, home + "/.zshrc", "write", "", true, engine.ResultDeny, -1},
		{catBin, home + "/.zshrc", "open", "read", false, engine.ResultObserve, -1},
		{catBin, home + "/proj/.env", "write", "", true, engine.ResultDeny, -1},
		{catBin, home + "/proj/.env.example", "write", "", false, engine.ResultAllow, -1},
		{catBin, home + "/.zsh_history", "write", "", true, engine.ResultDeny, -1},
		{zshBin, home + "/.zsh_history", "write", "", false, engine.ResultObserve, -1}, // the shell's own
		{catBin, home + "/src/x/main.go", "unlink", "", false, engine.ResultAllow, -1},
		{catBin, home + "/Documents/a.pdf", "unlink", "", true, engine.ResultDeny, -1},
		{catBin, home + "/Documents/a.pdf", "rename", "", false, engine.ResultObserve, -1}, // moves are not deletes
		{catBin, "/private/tmp/x", "unlink", "", false, engine.ResultAllow, -1},
		{catBin, home + "/.claude/projects/x.jsonl", "unlink", "", false, engine.ResultAllow, -1}, // agent state
		{catBin, home + "/Documents/.git/index.lock", "unlink", "", false, engine.ResultAllow, -1},
		{catBin, "/etc/hosts", "unlink", "", false, engine.ResultObserve, -1}, // not under ~
		{chrome, home + "/Library/Application Support/Google/Chrome/Default/Login Data", "open", "read", false, engine.ResultObserve, -1},
		{catBin, home + "/Library/Application Support/Google/Chrome/Default/Login Data", "open", "read", true, engine.ResultDeny, -1},
		{fakeSafe, home + "/Library/Safari/History.db", "open", "read", true, engine.ResultDeny, -1}, // not a SIP path
		{catBin, home + "/Library/Keychains/login.keychain-db", "open", "read", false, engine.ResultObserve, -1},
	}
	for _, c := range cases {
		d := l.FsOpFor("claude", c.id, c.path, c.op, c.access)
		if d.Block != c.block || d.Result != c.result || (c.chainIndex >= 0 && d.RuleIndex != c.chainIndex) {
			t.Errorf("%s %s %s: %+v", c.id.Path, c.op, c.path, d)
		}
		if d.Result != engine.ResultObserve && (d.Chain != ChainApp || d.Ref("claude") != FsRuleRef("claude", d.RuleIndex, d.Result)) {
			t.Errorf("chain %+v", d)
		}
	}
	// The old call has no identity: owner exceptions never match.
	if d := l.FsOp("claude", home+"/.ssh/id_ed25519", "open", "read"); !d.Block {
		t.Fatalf("FsOp: %+v", d)
	}
	if AgentOf([]engine.MatchRule{{SigningID: "com.anthropic.claude-code"}}) != "claude-code" ||
		AgentOf([]engine.MatchRule{{Path: "/opt/homebrew/bin/codex"}}) != "codex" ||
		AgentOf([]engine.MatchRule{{SigningID: "com.apple.Safari"}}) != "" {
		t.Fatal("AgentOf")
	}
}

// The all-programs chain: every tracked process, except lists, the
// stronger outcome, Watch for rules without a usable prefix.
func TestAllProgramsChain(t *testing.T) {
	l := mustLayer(t, `{"version":1,
		"profiles":[{"id":"agent","rules":[{"path":"/usr/local/bin/agent"}],"fs_enforcement_mode":"shadow",
			"fs_rules":[{"action":"allow","paths":["~/notes"]},{"action":"deny","paths":["~/work"],"ops":["write"]}]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["persistence","deletes"],"fs_preset_folders":["~/src"],
			"fs_rules":[{"action":"deny","paths":["~/notes","/**/*.key"],"ops":["read"],"except":[{"path":"/usr/bin/vim"}]}]}}`)
	agent := engine.Identity{Path: "/usr/local/bin/agent"}
	vim := engine.Identity{Path: "/usr/bin/vim"}
	if !l.AllFsEnforcing() || !l.AllFsRules() {
		t.Fatal("AllFsEnforcing")
	}
	// The deletes deny is on the home itself, *.key has no prefix: only
	// ~/notes and the persistence paths can block.
	pre := l.AllFsBlockPrefixes()
	want := map[string]bool{home + "/notes": true, home + "/.zshrc": true, home + "/Library/LaunchAgents": true, "/etc/cron": true, "/private/etc/cron": true, "/Library/LaunchAgents": true}
	got := map[string]bool{}
	for _, p := range pre {
		got[p] = true
		if p == home || p == "/" || p == "/etc" || p == "/private/etc" || strings.Contains(p, "*") {
			t.Errorf("unusable prefix %q", p)
		}
	}
	for p := range want {
		if !got[p] {
			t.Errorf("prefix %q missing from %v", p, pre)
		}
	}
	// The all chain's deny beats the app chain's allow.
	d := l.FsOpFor("agent", agent, home+"/notes/a.md", "open", "read")
	if !d.Block || d.Result != engine.ResultDeny || d.Chain != ChainAll || d.Ref("agent") != "local:all/fs/0" {
		t.Fatalf("all deny over app allow: %+v %q", d, d.Ref("agent"))
	}
	if d := l.FsOpFor("agent", vim, home+"/notes/a.md", "open", "read"); d.Block || d.Result != engine.ResultAllow || d.Chain != ChainApp {
		t.Fatalf("except: %+v", d)
	}
	// No usable prefix: would_deny even in enforce mode.
	if d := l.FsOpFor(DefaultID, catBin, home+"/x/server.key", "open", "read"); d.Block || d.Result != engine.ResultWouldDeny || d.Chain != ChainAll {
		t.Fatalf("watch only: %+v", d)
	}
	if d := l.FsOpFor(DefaultID, catBin, home+"/Documents/a.pdf", "unlink", ""); d.Block || d.Result != engine.ResultWouldDeny {
		t.Fatalf("deletes, all: %+v", d)
	}
	if d := l.FsOpFor(DefaultID, catBin, home+"/Library/Preferences/x.plist", "unlink", ""); d.Result != engine.ResultAllow {
		t.Fatalf("deletes, app state: %+v", d)
	}
	// The app chain in shadow, the all chain silent: would_deny from app.
	if d := l.FsOpFor("agent", agent, home+"/work/a", "write", ""); d.Block || d.Result != engine.ResultWouldDeny || d.Chain != ChainApp {
		t.Fatalf("app shadow: %+v", d)
	}
	// A rename into a protected file: both sides count in capture; here
	// the target alone.
	if d := l.FsOpFor(DefaultID, catBin, home+"/.zshrc", "rename", ""); !d.Block {
		t.Fatalf("persistence rename: %+v", d)
	}
	// The default profile's processes and an unknown profile get it too.
	if d := l.FsOpFor("", catBin, home+"/.bashrc", "write", ""); !d.Block {
		t.Fatalf("no profile: %+v", d)
	}
	var ls Layers
	ls.Set(501, l)
	if !ls.AnyAllFsEnforcing() || len(ls.AllFsBlockPrefixes()) != len(pre) {
		t.Fatal("Layers")
	}
	// Watch: never blocks, no prefixes.
	w := mustLayer(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["~/notes"],"ops":["read"]}]}}`)
	if d := w.FsOpFor(DefaultID, catBin, home+"/notes/a", "open", "read"); d.Block || d.Result != engine.ResultWouldDeny || w.AllFsEnforcing() || w.AllFsBlockPrefixes() != nil {
		t.Fatalf("watch: %+v", d)
	}
}

func TestPresetValidation(t *testing.T) {
	for _, src := range []string{
		`{"version":1,"profiles":[{"id":"all","rules":[{"path":"/x"}]}]}`,
		`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/x"}],"fs_presets":["nope"]}]}`,
		`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/x"}],"fs_presets":["deletes"]}]}`,
		`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/x"}],"fs_presets":["secrets","secrets"]}]}`,
		`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/x"}],"fs_preset_folders":["rel"]}]}`,
		`{"version":1,"all_programs":{"fs_rules":[{"action":"deny","paths":["/x"],"ops":["readwrite"]}]}}`,
		`{"version":1,"all_programs":{"fs_rules":[{"action":"maybe","paths":["/x"],"ops":[]}]}}`,
		`{"version":1,"all_programs":{"fs_rules":[{"action":"deny","paths":["/x"],"ops":[],"except":[{}]}]}}`,
		`{"version":1,"all_programs":{"fs_enforcement_mode":"block"}}`,
		`{"version":1,"all_programs":{"bogus":1}}`,
		// K13: "." and ".." segments.
		`{"version":1,"all_programs":{"fs_rules":[{"action":"deny","paths":["~/../other/**"],"ops":["read"]}]}}`,
		`{"version":1,"all_programs":{"fs_rules":[{"action":"deny","paths":["/etc/./x"],"ops":["read"]}]}}`,
		`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/x"}],"fs_rules":[{"action":"deny","paths":["~/a/../b"]}]}]}`,
		`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/x"}],"fs_presets":["deletes"],"fs_preset_folders":["~/src/.."]}]}`,
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("accepted %s", src)
		}
	}
}

func TestLiteralPrefix(t *testing.T) {
	for pat, want := range map[string]string{
		"~/.ssh/**": "~/.ssh", "/**/.env": "/", "~/": "~/", "~/a//b/": "~/a/b", "/etc/cron*/**": "/etc",
		"~/Library/Application Support/Google/Chrome/*/Login Data": "~/Library/Application Support/Google/Chrome",
		"~/*": "~/",
	} {
		if got := LiteralPrefix(pat); got != want {
			t.Errorf("LiteralPrefix(%q) = %q, want %q", pat, got, want)
		}
	}
	for pat, ok := range map[string]bool{"/": false, "~/": false, "/Users": false, "/Users/me": false, "/Users/me/x": true, "/etc": true, "~/x": true} {
		if _, got := UsablePrefix(pat, home); got != ok {
			t.Errorf("UsablePrefix(%q) = %v", pat, got)
		}
	}
}

// Every default sensitive path is in a filecat category: sensitive reads
// land in one, not in Other. (Here, not in filecat: profile imports it.)
func TestSensitiveDefaultsCategorized(t *testing.T) {
	for _, list := range [][]string{DefaultSensitivePaths} {
		for _, p := range list {
			abs := strings.Replace(p, "~/", "/Users/alice/", 1)
			if filecat.Classify(abs) == "" {
				t.Errorf("default sensitive path %q has no category", p)
			}
		}
	}
}

// The chain's prefilter (literal prefix, last segment) never changes a
// decision: compare with a plain engine walk on every preset and paths
// from filecat's patterns.
func TestChainPrefilterSameAsEngine(t *testing.T) {
	var rules []CompiledFsRule
	for _, all := range []bool{false, true} {
		r, err := CompileChain(ChainInput{
			All: all, Presets: PresetOrder, Folders: []string{"~/src", "~/w/*/build"}, Agent: "claude-code", Home: home,
			Custom: []FsRule{{Action: engine.ActionDeny, Paths: []string{"/**/*.pem", "~/a/{b,c}/*.key", "~/x/**"}, Ops: []string{}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r...)
	}
	c := newFsChain(rules, home, false)
	var paths []string
	for _, cat := range []string{filecat.SSH, filecat.Credentials, filecat.Browser, filecat.Persistence, filecat.History, filecat.Passwords} {
		for _, p := range filecat.Patterns(cat) {
			p = strings.ReplaceAll(strings.ReplaceAll(p, "**", "deep/x"), "*", "Default")
			paths = append(paths, strings.Replace(p, "~/", home+"/", 1))
		}
	}
	paths = append(paths, "/", home, home+"/src/a.go", home+"/w/p/build/o", home+"/Documents/x.lock", "/tmp/a.pem", home+"/a/b/k.key",
		home+"/a/d/k.key", home+"/x", home+"/x/y", home+"/.env", home+"/p/.env.local", home+"/p/.env.example", "/private/tmp/z", home+"/.ssh/id.pub", "")
	ids := []engine.Identity{{}, sshBin, catBin, zshBin, chrome}
	for _, p := range paths {
		for _, class := range []string{"read", "write", "create", "delete", "rename", "setattr", "exec", "readwrite"} {
			for _, id := range ids {
				v, i := c.match(id, p, class)
				wv, wi := engine.VerdictObserve, -1
				for k := range c.rules {
					if len(c.except[k]) > 0 && excepted(c.except[k], id) {
						continue
					}
					if v2, j := engine.FsRuleMatch(c.rules[k:k+1], p, class); j >= 0 {
						wv, wi = v2, k
						break
					}
				}
				if v != wv || i != wi {
					t.Fatalf("%q %s %v: got %v/%d, engine %v/%d", p, class, id.Path, v, i, wv, wi)
				}
			}
		}
	}
}

// A custom deny without a usable prefix decides first; a later preset
// deny with one still blocks (the custom rule must not turn Block into
// Watch).
func TestAllChainLaterEnforceableDeny(t *testing.T) {
	// The fixtures are macOS identities: use the macOS owner table on every
	// OS (another table blocks the owners).
	defer func(o string) { ownerOS = o }(ownerOS)
	ownerOS = "darwin"
	l := mustLayer(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets"],
		"fs_rules":[{"action":"deny","paths":["/**/id_*"],"ops":["read"]}]}}`)
	d := l.FsOpFor(DefaultID, catBin, home+"/.ssh/id_ed25519", "open", "read")
	if !d.Block || d.Result != engine.ResultDeny || d.Chain != ChainAll {
		t.Fatalf("later enforceable deny: %+v", d)
	}
	// The blocking rule is the preset's (enforceable), not the custom one.
	rules, _ := CompileChain(ChainInput{All: true, Presets: []string{PresetSecrets}, Custom: []FsRule{{Action: engine.ActionDeny, Paths: []string{"/**/id_*"}, Ops: []string{"read"}}}, Home: home})
	if r := rules[d.RuleIndex]; r.Origin != PresetSecrets || !*r.EnforceableAll {
		t.Fatalf("rule %d: %+v", d.RuleIndex, r)
	}
	// Elsewhere the custom rule still only watches.
	if d := l.FsOpFor(DefaultID, catBin, home+"/proj/id_x", "open", "read"); d.Block || d.Result != engine.ResultWouldDeny {
		t.Fatalf("watch only: %+v", d)
	}
	// The owner is excepted from the later deny too: no block.
	if d := l.FsOpFor(DefaultID, sshBin, home+"/.ssh/id_ed25519", "open", "read"); d.Block {
		t.Fatalf("owner: %+v", d)
	}
}

// Owners are trusted only by an identity a program cannot
// imitate. The reviewer's spoofs are blocked; the real owners are not.
func TestOwnersTrusted(t *testing.T) {
	defer func(o string) { ownerOS = o }(ownerOS)
	ownerOS = "darwin"
	l := mustLayer(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history"]}}`)
	blocked := func(id engine.Identity, p string) bool {
		return l.FsOpFor(DefaultID, id, p, "open", "read").Block
	}
	for _, c := range []struct {
		id engine.Identity
		p  string
	}{
		// K3: jsc and ruby are platform binaries under /System, not Safari.
		{engine.Identity{Path: "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc", SigningID: "com.apple.jsc"}, home + "/Library/Safari/History.db"},
		{engine.Identity{Path: "/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby", SigningID: "com.apple.ruby"}, home + "/Library/Cookies/Cookies.binarycookies"},
		// K5: copies in user-writable folders.
		{engine.Identity{Path: "/tmp/x/bin/terraform"}, home + "/.aws/credentials"},
		{engine.Identity{Path: "/tmp/claude"}, home + "/.claude/.credentials.json"},
		{engine.Identity{Path: "/tmp/Cellar/git/x"}, home + "/.git-credentials"},
		{engine.Identity{Path: "/tmp/google-cloud-sdk/cat"}, home + "/.config/gcloud/credentials.db"},
		{engine.Identity{Path: "/opt/homebrew/bin/gh"}, home + "/.config/gh/hosts.yml"},
		{engine.Identity{Path: "/usr/local/bin/aws"}, home + "/.aws/credentials"},
		// Signing id alone (ad-hoc signed with Anthropic's or Apple's id).
		{engine.Identity{Path: "/tmp/c", SigningID: "com.anthropic.claude-code"}, home + "/.claude/.credentials.json"},
		{engine.Identity{Path: "/tmp/ssh", SigningID: "com.apple.ssh"}, home + "/.ssh/id_ed25519"},
		{fakeSafe, home + "/Library/Safari/History.db"},
		// Google's other apps are not Chrome.
		{engine.Identity{Path: "/Applications/Google Drive.app/Contents/MacOS/Google Drive", SigningID: "com.google.drivefs", TeamID: "EQHXZ8M8AV"}, home + "/Library/Application Support/Google/Chrome/Default/Cookies"},
		// No trusted identity: blocked from its own files.
		{engine.Identity{Path: "/opt/homebrew/bin/node", SigningID: "node"}, home + "/.npmrc"},
		{engine.Identity{Path: "/opt/homebrew/Cellar/openssh/9.9/bin/ssh"}, home + "/.ssh/id_ed25519"},
		{catBin, home + "/.pgpass"},
		{catBin, home + "/.config/git/credentials"},
	} {
		if !blocked(c.id, c.p) {
			t.Errorf("%+v reads %s", c.id, c.p)
		}
	}
	for _, c := range []struct {
		id engine.Identity
		p  string
	}{
		{sshBin, home + "/.ssh/id_ed25519"},
		{engine.Identity{Path: "/usr/bin/ssh-keygen", SigningID: "com.apple.ssh-keygen"}, home + "/.ssh/id_ed25519"}, // K6
		{engine.Identity{Path: "/usr/libexec/ssh-sk-helper", SigningID: "com.apple.ssh-sk-helper"}, home + "/.ssh/id_ed25519_sk"},
		{chrome, home + "/Library/Application Support/Google/Chrome/Default/Cookies"},
		{engine.Identity{Path: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper", SigningID: "com.google.Chrome.helper", TeamID: "EQHXZ8M8AV"}, home + "/Library/Application Support/Google/Chrome/Default/Cookies"},
		{engine.Identity{Path: "/System/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari", SigningID: "com.apple.Safari"}, home + "/Library/Safari/History.db"},
		{engine.Identity{Path: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking", SigningID: "com.apple.WebKit.Networking"}, home + "/Library/Cookies/Cookies.binarycookies"},
		{engine.Identity{Path: home + "/.local/share/claude/versions/2.1.0", SigningID: "com.anthropic.claude-code", TeamID: "Q6L2SF6YDW"}, home + "/.claude/.credentials.json"},
		{engine.Identity{Path: "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/git-remote-https", SigningID: "com.apple.git-remote-http", TeamID: "59GAB85EFG"}, home + "/.git-credentials"},
		{engine.Identity{Path: "/Applications/Docker.app/Contents/Resources/bin/docker-credential-desktop", SigningID: "docker-credential-desktop", TeamID: "9BNSXJN65R"}, home + "/.docker/config.json"},
		{engine.Identity{Path: "/Applications/1Password.app/Contents/MacOS/1Password", SigningID: "com.1password.1password", TeamID: "2BUA8C4S2C"}, home + "/Library/Group Containers/2BUA8C4S2C.com.1password/x"},
	} {
		if blocked(c.id, c.p) {
			t.Errorf("owner %+v blocked on %s", c.id, c.p)
		}
	}
	// M2: owners that run any code are not owners.
	copilot := home + "/.config/github-copilot/apps.json"
	for _, id := range []engine.Identity{
		{Path: "/Applications/Rider.app/Contents/jbr/Contents/Home/bin/java", SigningID: "com.jetbrains.jbr.java", TeamID: "2ZEFAR8TH3"},
		{Path: "/Applications/Rider.app/Contents/jbr/Contents/Home/bin/jrunscript", SigningID: "com.jetbrains.jbr.jrunscript", TeamID: "2ZEFAR8TH3"},
		{Path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", SigningID: "com.microsoft.VSCode.helper.plugin", TeamID: "UBF8T346G9"},
		{Path: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", SigningID: "com.microsoft.VSCode", TeamID: "UBF8T346G9"},
	} {
		if !blocked(id, copilot) {
			t.Errorf("M2: %+v reads %s", id, copilot)
		}
	}
	if blocked(engine.Identity{Path: "/Applications/Rider.app/Contents/MacOS/rider", SigningID: "com.jetbrains.rider", TeamID: "2ZEFAR8TH3"}, copilot) {
		t.Error("M2: the IDE itself blocked")
	}
	// History: the system zsh writes its own; Homebrew zsh does not.
	if d := l.FsOpFor(DefaultID, zshBin, home+"/.zsh_history", "write", ""); d.Block {
		t.Errorf("system zsh: %+v", d)
	}
	if d := l.FsOpFor(DefaultID, engine.Identity{Path: "/opt/homebrew/bin/zsh"}, home+"/.zsh_history", "write", ""); !d.Block {
		t.Errorf("Homebrew zsh: %+v", d)
	}
	// No owner rule is a "/**/" glob, a user-writable prefix, or a signing
	// id alone, on any OS.
	for _, os := range []string{"darwin", "linux"} {
		ownerOS = os
		var all []engine.MatchRule
		for _, g := range append(secretGroups(), historyGroups()...) {
			all = append(all, g.owners...)
		}
		for _, r := range all {
			p := r.Path
			switch {
			case strings.HasPrefix(p, "/**") || strings.HasPrefix(p, "/*/") || strings.Contains(p, "Cellar") ||
				strings.HasPrefix(p, "/opt/homebrew") || strings.HasPrefix(p, "/usr/local") || strings.Contains(p, "/Users/"):
				t.Errorf("%s: untrusted path owner %+v", os, r)
			case r.TeamID == "" && p == "":
				t.Errorf("%s: signing id only %+v", os, r)
			case r.TeamID == "" && r.SigningIDPrefix != "":
				t.Errorf("%s: signing id prefix without team %+v", os, r)
			}
		}
	}
}

// A secret cannot be moved out and read there (mv ~/.ssh/id_ed25519
// /tmp/k; cat /tmp/k): the secrets preset denies renames too, on both
// sides; its owners still rename their files (ssh-keygen -p, git's lock
// file, Claude Code's token refresh); deletes stay to the deletes preset.
func TestSecretsRename(t *testing.T) {
	defer func(o string) { ownerOS = o }(ownerOS)
	ownerOS = "darwin"
	mv := engine.Identity{Path: "/bin/mv", SigningID: "com.apple.mv"}
	vim := engine.Identity{Path: "/usr/bin/vim", SigningID: "com.apple.vim"}
	keygen := engine.Identity{Path: "/usr/bin/ssh-keygen", SigningID: "com.apple.ssh-keygen"}
	git := engine.Identity{Path: "/Applications/Xcode.app/Contents/Developer/usr/bin/git", SigningID: "com.apple.git", TeamID: "59GAB85EFG"}
	claude := engine.Identity{Path: home + "/.local/share/claude/versions/2.1.0", SigningID: "com.anthropic.claude-code", TeamID: "Q6L2SF6YDW"}
	key := home + "/.ssh/id_ed25519"
	for _, src := range []string{
		`{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}}`,
		`{"version":1,"profiles":[{"id":"c","rules":[{"signing_id":"com.anthropic.claude-code"}],"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}]}`,
	} {
		l := mustLayer(t, src)
		prof := l.ProfileID(claude)
		// The app chain applies to the profile's processes: mv run by the agent.
		if d := l.FsOpFor(prof, mv, key, "rename", ""); !d.Block {
			t.Errorf("%s: mv the key out: %+v", src, d)
		}
		if d := l.FsOpFor(prof, mv, home+"/.aws/credentials", "rename", ""); !d.Block {
			t.Errorf("%s: mv the aws credentials: %+v", src, d)
		}
		if d := l.FsOpFor(prof, mv, key, "unlink", ""); d.Block {
			t.Errorf("%s: delete blocked by secrets: %+v", src, d)
		}
		if d := l.FsOpFor(prof, vim, home+"/.ssh/config", "rename", ""); d.Block {
			t.Errorf("%s: vim saves ~/.ssh/config: %+v", src, d)
		}
		if d := l.FsOpFor(prof, claude, home+"/.claude/.credentials.json", "rename", ""); d.Block {
			t.Errorf("%s: Claude Code refreshes its token: %+v", src, d)
		}
	}
	l := mustLayer(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}}`)
	for _, c := range []struct {
		id engine.Identity
		p  string
	}{{keygen, key}, {sshBin, home + "/.ssh/known_hosts"}, {git, home + "/.git-credentials"}} {
		if d := l.FsOpFor(DefaultID, c.id, c.p, "rename", ""); d.Block {
			t.Errorf("owner %s renames %s: %+v", c.id.Path, c.p, d)
		}
	}
}

// K8: kernel prefixes are string prefixes, as narrow as the pattern
// allows.
func TestKernelPrefixes(t *testing.T) {
	ch := home + "/Library/Application Support/Google/Chrome"
	for pat, want := range map[string][]string{
		"/private/etc/cron*/**":   {"/private/etc/cron"},
		"~/.ssh":                  {home + "/.ssh"},
		"~/.config/{gh,glab-cli}": {home + "/.config/"},
		"~/Library/Application Support/Google/Chrome/*/Login Data":      {ch + "/Default/Login Data", ch + "/Profile "},
		"~/Library/Application Support/Google/Chrome/*/Network/Cookies": {ch + "/Default/Network/Cookies", ch + "/Profile "},
		"~/other/*/x": {home + "/other/"},
	} {
		got := KernelPrefixes(pat, home)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: %q, want %q", pat, got, want)
		}
	}
	l := mustLayer(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}}`)
	for _, p := range l.AllFsBlockPrefixes() {
		if p == ch || p == ch+"/" {
			t.Errorf("whole Chrome user data folder selected: %q", p)
		}
	}
	if got := dedupPrefixes([]string{"/a/b/x", "/a/b c", "/a/b", "/a/c"}); strings.Join(got, "|") != "/a/b|/a/c" {
		t.Errorf("dedup: %q", got)
	}
}

// H2: "\x" in a glob is x for the engine; the prefixes (checks,
// prefilter, kernel filter, enforceability) read it the same way, and a
// "\" that does not escape a glob character is refused.
func TestGlobEscapes(t *testing.T) {
	for _, c := range []struct{ pat, lp, kp, sample string }{
		{`~/\.ssh/**`, "~/.ssh", home + "/.ssh/", home + "/.ssh/id_rsa"},
		{`/\dev/nul[l]`, "/dev", "/dev/nul", "/dev/null"},
		{`~/Libr\ary/**`, "~/Library", home + "/Library/", home + "/Library/x"},
		{`/\tmp/**`, "/tmp", "/tmp/", "/tmp/x"},
		{`~/p/app/\[id\]/*.tsx`, "~/p/app/[id]", home + "/p/app/[id]/", home + "/p/app/[id]/page.tsx"},
		{`~/a\*b`, "~/a*b", home + "/a*b", home + "/a*b"},
	} {
		if got := LiteralPrefix(c.pat); got != c.lp {
			t.Errorf("LiteralPrefix(%q) = %q, want %q", c.pat, got, c.lp)
		}
		if got := KernelPrefixes(c.pat, home); len(got) != 1 || got[0] != c.kp {
			t.Errorf("KernelPrefixes(%q) = %q, want %q", c.pat, got, c.kp)
		}
		// The prefilter keeps the engine's match.
		r := FsRule{Action: engine.ActionDeny, Paths: []string{c.pat}, Ops: []string{"read"}}
		ch := newFsChain([]CompiledFsRule{{FsRule: r}}, home, false)
		if !engine.PathAllowed(expandHome([]string{c.pat}, home), nil, c.sample) {
			t.Fatalf("%s: engine does not match %s", c.pat, c.sample)
		}
		if v, _ := ch.match(engine.Identity{}, c.sample, "read"); v != engine.VerdictDeny {
			t.Errorf("%s on %s: chain %v", c.pat, c.sample, v)
		}
	}
	// The checks see through the escapes.
	for _, pat := range []string{`/\dev/nul[l]`, `~/Libr\ary/**`, `/\tmp/**`} {
		in := CheckInput{All: true, Home: home, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{pat}}}}}
		if !hasError(CheckRules(in)) {
			t.Errorf("%s: no error", pat)
		}
	}
	// Refused: "\" before a character that is not a glob character.
	for _, pat := range []string{`~/\.ssh/**`, `/\dev/nul[l]`, `~/Libr\ary/**`, `/\tmp/**`, `~/a\`, `~/\.ssh`} {
		if err := ValidatePut(RuleCardPut{Mode: ModeBlock, Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{pat}}}}, true, home); err == nil || !strings.Contains(err.Error(), "escapes") {
			t.Errorf("%s accepted: %v", pat, err)
		}
	}
	// An escaped glob character: valid, enforceable, blocks.
	src := `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/p/app/\\[id\\]/*.tsx"],"ops":["write"]}]}}`
	l := mustLayer(t, src)
	if got := l.AllFsBlockPrefixes(); len(got) != 1 || got[0] != home+"/p/app/[id]/" {
		t.Errorf("prefixes: %q", got)
	}
	if d := l.FsOpFor(DefaultID, engine.Identity{Path: "/usr/bin/vim"}, home+"/p/app/[id]/page.tsx", "open", "write"); !d.Block {
		t.Errorf("escaped rule: %+v", d)
	}
	// Enforceability follows the kernel prefix: a glob in the home
	// whose text prefix is narrow can block; one that selects the whole
	// home or every home cannot.
	for pat, ok := range map[string]bool{"/Users/me/x*": true, "~/.*/**": true, "/Users/m*/x": false, "/U*/**": false, "~/*": false, "/home/*/.ssh": false} {
		if _, got := UsablePrefix(pat, home); got != ok {
			t.Errorf("UsablePrefix(%q) = %v", pat, got)
		}
	}
}

// The built-in rules (always in force) protect the
// layer file's folder, and the store in it against reads, for every
// program but the host app; they are first in the all-programs chain and
// select the folder.
func TestBuiltinLayerRule(t *testing.T) {
	dir := home + "/Library/Group Containers/group.co.greywatch/data"
	host := []engine.MatchRule{{TeamID: "ABCDE12345", SigningID: "co.greywatch.app"}}
	hostID := engine.Identity{Path: "/Applications/Greywatch.app/Contents/MacOS/Greywatch", TeamID: "ABCDE12345", SigningID: "co.greywatch.app"}
	compile := func(src string) *Layer {
		t.Helper()
		f, err := Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		l, err := Compile(f, Options{Home: home, LayerDir: dir, HostApp: host})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// Only a program card in Block: the all-programs client must start.
	l := compile(`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/usr/local/bin/a"}],"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}]}`)
	if !l.AllFsEnforcing() || !l.AllFsRules() {
		t.Fatal("builtin does not enforce")
	}
	container := path.Dir(dir)
	if p := l.AllFsBlockPrefixes(); len(p) != 1 || p[0] != container[:len(container)-1] || path.Dir(p[0]) != home+"/Library/Group Containers" {
		t.Fatalf("prefixes %q", p)
	}
	// M3: the container cannot be renamed or deleted (that moves the
	// file); the system still writes in it.
	for _, op := range []string{"rename", "unlink"} {
		if d := l.FsOpFor(DefaultID, catBin, container, op, ""); !d.Block || d.RuleIndex != 1 {
			t.Errorf("cat %s the container: %+v", op, d)
		}
		if d := l.FsOpFor(DefaultID, catBin, dir, op, ""); !d.Block || d.RuleIndex != 0 {
			t.Errorf("cat %s the data folder: %+v", op, d)
		}
		if d := l.FsOpFor(DefaultID, hostID, container, op, ""); d.Block {
			t.Errorf("host app %s the container: %+v", op, d)
		}
	}
	for _, p := range []string{container + "/Library/Preferences/group.co.greywatch.plist", container + "x", container + "/other"} {
		if d := l.FsOpFor(DefaultID, catBin, p, "write", ""); d.Block {
			t.Errorf("write %s: %+v", p, d)
		}
		if d := l.FsOpFor(DefaultID, catBin, p, "rename", ""); d.Block {
			t.Errorf("rename %s: %+v", p, d)
		}
	}
	d := l.FsOpFor(DefaultID, catBin, dir+"/local-layer.json", "rename", "")
	if !d.Block || d.Chain != ChainAll || d.Ref(DefaultID) != "local:all/fs/0" {
		t.Fatalf("cat renames the layer: %+v", d)
	}
	if d := l.FsOpFor("a", catBin, dir+"/local/store.db", "write", ""); !d.Block {
		t.Fatalf("store write: %+v", d)
	}
	if d := l.FsOpFor(DefaultID, hostID, dir+"/local-layer.json", "rename", ""); d.Block || d.Result != engine.ResultObserve {
		t.Fatalf("host app: %+v", d)
	}
	if d := l.FsOpFor(DefaultID, catBin, dir+"/local-layer.json", "open", "read"); d.Block {
		t.Fatalf("read: %+v", d)
	}
	// The store is closed to reads for every program but the host app
	// (the third rule): a day file, the folder itself (a listing), and an
	// open for read and write. The CA files next to the store stay open:
	// programs read them.
	store := dir + "/" + StoreFolder
	for _, p := range []string{store + "/days/2026-12-11/net.db", store + "/meta.db", store, store + "/days"} {
		d := l.FsOpFor(DefaultID, catBin, p, "open", "read")
		if !d.Block || d.Chain != ChainAll || d.Ref(DefaultID) != "local:all/fs/2" {
			t.Errorf("cat reads %s: %+v", p, d)
		}
		if d := l.FsOpFor(DefaultID, hostID, p, "open", "read"); d.Block || d.Result != engine.ResultObserve {
			t.Errorf("host app reads %s: %+v", p, d)
		}
	}
	if d := l.FsOpFor("a", catBin, store+"/meta.db", "open", "readwrite"); !d.Block {
		t.Errorf("read and write open of the store: %+v", d)
	}
	if d := l.FsClassFor(DefaultID, catBin, store+"/meta.db", "read"); !d.Block || d.RuleIndex != 2 {
		t.Errorf("read class (a clone or link of a store file counts as a read): %+v", d)
	}
	for _, p := range []string{dir + "/mitm-ca.crt", dir + "/ca-bundle.pem", dir + "/ca-env.sh", dir + "/localx", dir, container} {
		if d := l.FsOpFor(DefaultID, catBin, p, "open", "read"); d.Block {
			t.Errorf("cat reads %s: %+v", p, d)
		}
	}
	// All programs in Watch with a program in Block: the builtin blocks,
	// the Watch rules do not; refs count the builtin.
	l = compile(`{"version":1,"profiles":[{"id":"a","rules":[{"path":"/usr/local/bin/a"}],"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}],
		"all_programs":{"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["~/notes"],"ops":["write"]}]}}`)
	if d := l.FsOpFor(DefaultID, catBin, home+"/notes/a", "write", ""); d.Block || d.Result != engine.ResultWouldDeny || d.RuleIndex != 3 {
		t.Fatalf("watch rule: %+v", d)
	}
	if d := l.FsOpFor(DefaultID, catBin, dir+"/x", "create", ""); !d.Block {
		t.Fatalf("builtin under watch: %+v", d)
	}
	if p := l.AllFsBlockPrefixes(); len(p) != 1 || p[0] != container[:len(container)-1] {
		t.Fatalf("watch prefixes %q", p)
	}
	// Nothing in Block, or no file at all: the builtin still blocks
	// (changes go through the confirmed API only).
	for _, src := range []string{`{"version":1,"all_programs":{"fs_enforcement_mode":"shadow","fs_presets":["secrets"]}}`, `{"version":1}`} {
		l = compile(src)
		if !l.AllFsEnforcing() || !l.FsOpFor(DefaultID, catBin, dir+"/x", "create", "").Block ||
			!l.FsOpFor(DefaultID, catBin, dir+"/local-layer.json", "write", "").Block {
			t.Fatalf("builtin without Block: %s", src)
		}
		if d := l.FsOpFor(DefaultID, hostID, dir+"/local-layer.json", "write", ""); d.Block {
			t.Fatalf("host app without Block: %+v", d)
		}
		if p := l.AllFsBlockPrefixes(); len(p) != 1 || p[0] != container[:len(container)-1] {
			t.Fatalf("prefixes without Block %q", p)
		}
	}
	// No layer folder (not macOS): no builtin.
	f, _ := Parse([]byte(`{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["persistence"]}}`))
	if l, _ := Compile(f, Options{Home: home}); l.FsOpFor(DefaultID, catBin, dir+"/x", "create", "").Block {
		t.Fatal("builtin without a layer folder")
	}
	// The rules page shows it first, as origin builtin.
	src := `{"version":1,"profiles":[{"id":"a","rules":[{"path":"/usr/local/bin/a"}],"fs_enforcement_mode":"enforce","fs_presets":["secrets"]}]}`
	page := RulesOf([]byte(src), RulesOptions{Home: home, LayerDir: dir})
	if c := page.AllPrograms.Compiled; len(c) != 3 || c[0].Origin != OriginBuiltin || c[0].Paths[0] != dir ||
		c[1].Origin != OriginBuiltin || c[1].Paths[0] != home+"/Library/Group Containers/group.co.greywatc[h]" ||
		c[2].Origin != OriginBuiltin || c[2].Paths[0] != dir+"/local" || len(c[2].Ops) != 1 || c[2].Ops[0] != "read" {
		t.Fatalf("card: %+v", c)
	}
	ff, _ := Parse([]byte(src))
	if b := BuiltinFor(ff, "a", RuleCardPut{Mode: ModeWatch, Presets: []string{PresetSecrets}}, RulesOptions{LayerDir: dir}); len(b) != 3 {
		t.Fatalf("builtin after the card goes to Watch: %+v", b)
	}
	if b := BuiltinFor(ff, "a", RuleCardPut{Mode: ModeBlock}, RulesOptions{}); b != nil {
		t.Fatalf("builtin without a layer folder: %+v", b)
	}
	// The exact glob escapes the folder's glob characters.
	g := exactGlob("/Users/a[1]/x{y}")
	if g != `/Users/a\[1\]/x\{y[\}]` || !engine.PathAllowed([]string{g}, nil, "/Users/a[1]/x{y}") ||
		engine.PathAllowed([]string{g}, nil, "/Users/a[1]/x{y}/z") || engine.PathAllowed([]string{g}, nil, "/Users/a1/x{y}") {
		t.Errorf("exactGlob: %s", g)
	}
	// The push carries the folder and the host app.
	push := `{"uid":501,"home":"` + home + `","layer_dir":"` + dir + `","host_app":[{"team_id":"ABCDE12345","signing_id":"co.greywatch.app"}],"file":` + src + `}`
	if _, l, err := ParsePush([]byte(push)); err != nil || !l.AllFsEnforcing() {
		t.Fatalf("push: %v", err)
	}
	if _, _, err := ParsePush([]byte(`{"uid":501,"home":"` + home + `","layer_dir":"rel/x"}`)); err == nil {
		t.Fatal("relative layer_dir accepted")
	}
}
