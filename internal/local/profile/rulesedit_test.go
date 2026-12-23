package profile

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

func checkCodes(cs []RuleCheck, level string) map[string]bool {
	m := map[string]bool{}
	for _, c := range cs {
		if c.Level == level {
			m[c.Code] = true
		}
	}
	return m
}

func TestCheckRules(t *testing.T) {
	deny := func(paths []string, ops ...string) FsRule {
		return FsRule{Action: engine.ActionDeny, Paths: paths, Ops: ops}
	}
	errs := []struct {
		code string
		in   CheckInput
	}{
		{"broad_deny", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/"}, "write")}}}},
		{"broad_deny", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"~/"}, "read")}}}},
		{"broad_deny", CheckInput{Home: home, Put: RuleCardPut{Rules: []FsRule{deny([]string{"/Users/me"}, "read")}}}},
		{"broad_deny", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/usr/**"}, "write")}}}},
		{"broad_deny", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/Users/*"}, "read")}}}},
		{"atomic_save", CheckInput{Home: home, Put: RuleCardPut{Rules: []FsRule{deny([]string{"~/Library"}, "rename")}}}},
		{"atomic_save", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/private"}, "delete")}}}},
		{"atomic_save", CheckInput{Agent: "claude-code", Home: home, Put: RuleCardPut{Rules: []FsRule{deny([]string{"~/.claude"}, "delete")}}}},
		{"exec_system", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/usr/bin/*"}, "exec")}}}},
		{"exec_system", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/bin/zsh"}, "exec")}}}},
		{"read_self", CheckInput{ExePath: "/usr/local/bin/agent", Put: RuleCardPut{Rules: []FsRule{deny([]string{"/usr/local/bin"}, "read")}}}},
		{"read_loader", CheckInput{Put: RuleCardPut{Rules: []FsRule{deny([]string{"/usr/lib/dyld"}, "read")}}}},
		{"deletes_no_folders", CheckInput{Put: RuleCardPut{Presets: []string{PresetDeletes}}}},
	}
	for _, c := range errs {
		c.in.Put.Mode = ModeBlock
		if got := checkCodes(CheckRules(c.in), CheckError); !got[c.code] {
			t.Errorf("%s: %+v gave %v", c.code, c.in.Put, CheckRules(c.in))
		}
		// E1: on a Watch or Off card the same check is a warning.
		for _, m := range []string{ModeWatch, ModeOff} {
			c.in.Put.Mode = m
			if cs := CheckRules(c.in); hasError(cs) || !checkCodes(cs, CheckWarning)[c.code] {
				t.Errorf("%s in %s: %+v", c.code, m, cs)
			}
		}
	}
	// Fine: narrow denies.
	ok := CheckInput{Home: home, ExePath: "/usr/local/bin/agent", Sensitive: DefaultSensitivePaths, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{
		deny([]string{"~/.ssh"}, "read"), deny([]string{"~/Documents"}, "delete"), deny([]string{"/usr/bin/curl"}, "exec"),
		deny([]string{"/**/.env"}, "write"),
	}}}
	if cs := CheckRules(ok); hasError(cs) || len(cs) != 0 {
		t.Errorf("narrow rules: %+v", cs)
	}
	warns := []struct {
		code string
		in   CheckInput
	}{
		{"wide_allow", CheckInput{Put: RuleCardPut{Rules: []FsRule{{Action: engine.ActionAllow, Paths: []string{"~/"}}}}}},
		{"shadowed", CheckInput{Home: home, Sensitive: DefaultSensitivePaths, Put: RuleCardPut{Rules: []FsRule{deny([]string{"~/.ssh"}), deny([]string{"~/.ssh/id_rsa"}, "read")}}}},
		{"reads_not_recorded", CheckInput{Home: home, Sensitive: DefaultSensitivePaths, Put: RuleCardPut{Rules: []FsRule{deny([]string{"~/Documents"}, "read")}}}},
		{"block_all_unavailable", CheckInput{All: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{deny([]string{"~/x"}, "write")}}}},
		{"watch_only", CheckInput{All: true, BlockAll: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{deny([]string{"/**/.env"}, "write")}}}},
		{"watch_only", CheckInput{All: true, BlockAll: true, Put: RuleCardPut{Mode: ModeBlock, Presets: []string{PresetDeletes}, PresetFolders: []string{"~/src"}}}},
		{"owner_untrusted", CheckInput{Put: RuleCardPut{Mode: ModeBlock, Presets: []string{PresetSecrets}}}},
		{"deletes_folder_wide", CheckInput{Put: RuleCardPut{Presets: []string{PresetDeletes}, PresetFolders: []string{"~/"}}}},
	}
	for _, c := range warns {
		if got := checkCodes(CheckRules(c.in), CheckWarning); !got[c.code] {
			t.Errorf("%s: %+v gave %v", c.code, c.in.Put, CheckRules(c.in))
		}
	}
	// No shadow warning for a later rule that is wider.
	if got := checkCodes(CheckRules(CheckInput{Sensitive: DefaultSensitivePaths, Put: RuleCardPut{Rules: []FsRule{deny([]string{"~/.ssh/id_rsa"}, "read"), deny([]string{"~/.ssh"}, "read")}}}), CheckWarning); got["shadowed"] {
		t.Error("wider later rule reported as shadowed")
	}
}

const layerSrc = `{
  "version": 1,
  "profiles": [
    {
      "name": "Claude Code",
      "id": "claude",
      "rules": [{"signing_id": "com.anthropic.claude-code"}],
      "capture_bodies": true
    },
    {"id": "Tool", "rules": [{"path": "/opt/tool"}], "fs_rules": [{"action": "deny", "paths": ["~/x"], "ops": ["write"]}], "fs_enforcement_mode": "shadow"}
  ],
  "default_profile": {"exclude_hosts": ["x.example"], "fs_reads": true}
}`

func TestRulesEdit(t *testing.T) {
	opt := RulesOptions{Home: home, Capabilities: RulesCapabilities{BlockPrograms: true, OS: "darwin"}}
	page := RulesOf([]byte(layerSrc), opt)
	if page.FileState != "ok" || len(page.Programs) != 2 || page.AllPrograms.ID != AllID || page.AllPrograms.Mode != ModeOff || len(page.Presets) != 4 {
		t.Fatalf("page: %+v", page)
	}
	cl, tool := page.Programs[0], page.Programs[1]
	if cl.Agent != "claude-code" || !cl.OtherFields || !cl.Editable || cl.Match.SigningID != "com.anthropic.claude-code" || cl.Name != "Claude Code" {
		t.Fatalf("claude card: %+v", cl)
	}
	if tool.Mode != ModeWatch || len(tool.Rules) != 1 || len(tool.Compiled) != 1 || tool.OtherFields {
		t.Fatalf("tool card: %+v", tool)
	}

	// Program card: presets and a custom rule; keys keep their order.
	put := RuleCardPut{
		Mode: ModeBlock, Presets: []string{PresetSecrets, PresetDeletes}, PresetFolders: []string{"~/src"},
		Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{"~/Documents/private"}, Ops: []string{"read"}}},
	}
	out, err := SetRules([]byte(layerSrc), "claude", put, opt)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"name": "Claude Code",
      "id": "claude"`) || !strings.Contains(s, `"fs_enforcement_mode": "enforce"`) || !strings.Contains(s, `"fs_presets": [`) {
		t.Fatalf("edit:\n%s", s)
	}
	c, err := CardFor(out, "claude", opt)
	if err != nil || c.Mode != ModeBlock || len(c.Rules) != 1 || c.Compiled[0].Origin != OriginCustom || c.Compiled[1].Origin != PresetSecrets {
		t.Fatalf("card after edit: %+v %v", c, err)
	}
	// The compiled chain is what capture evaluates.
	f, _ := Parse(out)
	l, err := Compile(f, Options{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if d := l.FsOpFor("claude", catBin, home+"/Documents/private/a", "open", "read"); !d.Block || d.RuleIndex != 0 {
		t.Fatalf("compiled: %+v", d)
	}
	if d := l.FsOpFor("claude", catBin, home+"/.claude/.credentials.json", "open", "read"); d.Block || c.Compiled[d.RuleIndex].Origin != PresetSecrets {
		t.Fatalf("own credentials: %+v", d)
	}

	// An unsafe save is refused with its checks.
	_, err = SetRules([]byte(layerSrc), "claude", RuleCardPut{Mode: ModeBlock, Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{"/"}, Ops: []string{"delete", "rename"}}}}, opt)
	var ce *ChecksError
	if !errors.As(err, &ce) || !checkCodes(ce.Checks, CheckError)["broad_deny"] {
		t.Fatalf("unsafe: %v", err)
	}
	for _, bad := range []RuleCardPut{
		{Mode: "enforce"},
		{Mode: ModeBlock, Rules: []FsRule{{Action: engine.ActionDeny, Ops: []string{"read"}}}},
		{Mode: ModeBlock, Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{"~/x"}, Except: []engine.MatchRule{{Path: "/bin/x"}}}}},
		{Mode: ModeBlock, Presets: []string{"nope"}},
	} {
		if _, err := SetRules([]byte(layerSrc), "claude", bad, opt); err == nil || errors.As(err, &ce) {
			t.Errorf("accepted or wrong error %+v: %v", bad, err)
		}
	}
	if _, err := SetRules([]byte(layerSrc), "nope", put, opt); !errors.Is(err, ErrUnknownProfile) {
		t.Fatalf("unknown: %v", err)
	}

	// All programs: except allowed; off with nothing removes the object.
	allPut := RuleCardPut{Mode: ModeWatch, Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{"~/notes"}, Ops: []string{"read"}, Except: []engine.MatchRule{{Path: "/usr/bin/vim"}}}}}
	out, err = SetRules(nil, AllID, allPut, opt)
	if err != nil || !strings.Contains(string(out), `"all_programs"`) || !strings.Contains(string(out), `"except"`) {
		t.Fatalf("all: %s %v", out, err)
	}
	out, err = SetRules(out, AllID, RuleCardPut{Mode: ModeOff}, opt)
	if err != nil || strings.Contains(string(out), "all_programs") {
		t.Fatalf("all off: %s %v", out, err)
	}

	// Add a program: an owned one returns its profile; a new one copies
	// the default's capture.
	if _, id, err := AddProgram([]byte(layerSrc), claudeCode, "", false); err != nil || id != "claude" {
		t.Fatalf("owned: %q %v", id, err)
	}
	out, id, err := AddProgram([]byte(layerSrc), engine.Identity{Path: "/usr/local/bin/my tool"}, "my tool", false)
	if err != nil || id != "rules:my-tool" {
		t.Fatalf("add: %q %v", id, err)
	}
	f, _ = Parse(out)
	np := f.Profiles[2]
	if np.Rules[0].Path != "/usr/local/bin/my tool" || !np.CaptureBodies || len(np.BodyHosts) != len(AIHosts) || !np.FsReads || np.ExcludeHosts[0] != "x.example" {
		t.Fatalf("new profile: %+v", np)
	}
	if c, _ := CardFor(out, id, opt); !c.Created || c.OtherFields {
		t.Fatalf("created card: %+v", c)
	}
	out2, err := SetRules(out, id, RuleCardPut{Mode: ModeWatch, Presets: []string{PresetPersistence}}, opt)
	if err != nil {
		t.Fatal(err)
	}
	// Removing its rules removes a page-made profile; a user profile keeps
	// everything else.
	out3, removed, err := RemoveRules(out2, id)
	if err != nil || !removed || strings.Contains(string(out3), "rules:my-tool") {
		t.Fatalf("remove created: %v %v", removed, err)
	}
	out4, removed, err := RemoveRules([]byte(layerSrc), "Tool")
	if err != nil || removed || strings.Contains(string(out4), "fs_rules") || !strings.Contains(string(out4), `"id": "Tool"`) {
		t.Fatalf("remove user: %s %v %v", out4, removed, err)
	}

	// Script ambiguity, an invalid file, upper-case keys.
	amb := `{"version":1,"profiles":[{"id":"g","rules":[{"signing_id":"node","script_glob":"**/gemini/**"}]}]}`
	if _, _, err := AddProgram([]byte(amb), engine.Identity{SigningID: "node"}, "", false); !errors.Is(err, ErrNotEditable) {
		t.Fatalf("ambiguous: %v", err)
	}
	if p := RulesOf([]byte(`{"version":2}`), opt); p.FileState != "invalid" || p.InvalidError == "" {
		t.Fatalf("invalid: %+v", p)
	}
	if p := RulesOf(nil, opt); p.FileState != "missing" || len(p.Programs) != 0 {
		t.Fatalf("missing: %+v", p)
	}
	upper := `{"version":1,"Profiles":[{"id":"a","rules":[{"path":"/x"}]}]}`
	if p := RulesOf([]byte(upper), opt); p.AllPrograms.Editable {
		t.Fatal("upper-case keys editable")
	}
	if _, err := SetRules([]byte(upper), AllID, allPut, opt); !errors.Is(err, ErrNotEditable) {
		t.Fatalf("upper: %v", err)
	}
}

// The reviewer's system-breaking rules (home /Users/me, all programs,
// Block): each is an error.
func TestCheckRulesSystemBreaking(t *testing.T) {
	deny := func(path string, ops ...string) FsRule {
		return FsRule{Action: engine.ActionDeny, Paths: []string{path}, Ops: ops}
	}
	for _, c := range []struct {
		r     FsRule
		agent string
	}{
		{r: deny("/dev")},
		{r: deny("/private/var", "read")},
		{r: deny("/private/var/**", "write", "create")},
		{r: deny("/private/etc", "write")},
		{r: deny("~/Library", "write", "create")},
		{r: deny("~/Library/Preferences", "read")},
		{r: deny("/private/var/folders", "create", "write")},
		{r: deny("/opt/homebrew", "read")},
		{r: deny("/nix")},
		{r: deny("/Volumes")},
		{r: deny("/{Users,private}/**", "delete", "rename")},
		{r: deny("~/Lib*/**", "delete", "rename")},
		{r: deny("~/**/*.json", "delete", "rename")},
		{r: deny("/**/*.lock", "delete")},
		{r: deny("~/**/.git/**", "delete", "rename")},
		{r: deny("~/.claude", "write"), agent: "claude-code"},
		{r: deny("~/.claude", "create"), agent: "claude-code"},
		{r: deny("~/.claude", "read"), agent: "claude-code"},
		// Case: the file system folds.
		{r: deny("~/library/caches", "delete")},
	} {
		in := CheckInput{All: c.agent == "", Agent: c.agent, Home: home, Fold: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{c.r}}}
		if cs := CheckRules(in); !hasError(cs) {
			t.Errorf("%v %v (%s): no error: %+v", c.r.Paths, c.r.Ops, c.agent, cs)
		}
	}
	// H3: devices, system data, the keychains.
	for _, c := range []struct {
		r   FsRule
		all bool
	}{
		{r: deny("/dev/null", "write")},
		{r: deny("/dev/tty")},
		{r: deny("/dev/fd/**")},
		{r: deny("/dev/urandom", "read")},
		{r: deny("/proc/self/**", "read")},
		{r: deny("/sys/**", "read"), all: true},
		{r: deny("/etc/ld.so.cache", "read")},
		{r: deny("/etc/passwd", "read")},
		{r: deny("/etc/group", "read")},
		{r: deny("/etc/resolv.conf", "read")},
		{r: deny("/etc/nsswitch.conf", "read")},
		{r: deny("/etc/hosts", "read")},
		{r: deny("/etc/localtime", "read")},
		{r: deny("/usr/share/**", "read")},
		{r: deny("/private/etc/hosts", "read"), all: true},
		{r: deny("~/Library/Keychains/**", "write")},
		{r: deny("~/Library/Keychains/**", "write"), all: true},
	} {
		in := CheckInput{All: c.all, Home: home, Fold: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{c.r}}}
		if cs := CheckRules(in); !hasError(cs) {
			t.Errorf("H3 %v %v (all %v): no error: %+v", c.r.Paths, c.r.Ops, c.all, cs)
		}
	}
	// Narrow neighbours stay fine.
	for _, r := range []FsRule{deny("/etc/hosts", "write"), deny("~/Library/Keychains/login.keychain-db", "read"), deny("/usr/share/x/secret", "write")} {
		in := CheckInput{All: true, Home: home, Fold: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{r}}}
		if cs := CheckRules(in); hasError(cs) {
			t.Errorf("H3 narrow %v %v: %+v", r.Paths, r.Ops, cs)
		}
	}
	// M1: the agent's state named by globs (~/.claude.json*, /tmp/claude-*,
	// ~/.aider*).
	for _, c := range []struct {
		r     FsRule
		agent string
	}{
		{deny("~/.claude.json", "write"), "claude-code"},
		{deny("~/.claude.json", "rename"), "claude-code"},
		{deny("~/.claude.json", "create"), "claude-code"},
		{deny("~/.claude.json*", "write"), "claude-code"},
		{deny("/tmp/claude-*/**", "write"), "claude-code"},
		{deny("/private/tmp/claude-501", "create"), "claude-code"},
		{deny("/tmp/cc-socks/**", "create"), "claude-code"},
		{deny("~/.aider.chat.history.md", "write"), "aider"},
		{deny("~/.claude.json", "write"), ""},
	} {
		in := CheckInput{All: c.agent == "", Agent: c.agent, Home: home, Fold: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{c.r}}}
		if cs := CheckRules(in); !hasError(cs) {
			t.Errorf("M1 %v %v (%s): no error: %+v", c.r.Paths, c.r.Ops, c.agent, cs)
		}
	}
	// Another agent's state stays fine for a program card.
	if cs := CheckRules(CheckInput{Agent: "codex", Home: home, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{deny("~/.claude.json", "write")}}}); hasError(cs) {
		t.Errorf("M1 codex: %+v", cs)
	}
	// A rename deny over a project folder: a warning, not an error.
	isDir := func(p string) bool { return p == home+"/code" }
	in := CheckInput{Home: home, IsDir: isDir, Put: RuleCardPut{Rules: []FsRule{deny("~/code", "rename")}}}
	if cs := CheckRules(in); hasError(cs) || !checkCodes(cs, CheckWarning)["subtree_changes"] {
		t.Errorf("~/code rename: %+v", cs)
	}
	in.Put.Rules = []FsRule{deny("~/code/**", "rename")}
	in.IsDir = nil
	if cs := CheckRules(in); hasError(cs) || !checkCodes(cs, CheckWarning)["subtree_changes"] {
		t.Errorf("~/code/** rename: %+v", cs)
	}
	// Narrow rules stay fine, a file's delete deny too.
	for _, r := range []FsRule{
		deny("~/.claude/.credentials.json", "read"), deny("~/.config/gh", "read"), deny("/private/etc/hosts", "write"),
		deny("~/proj/.env", "delete"), deny("/**/.env", "write"), deny("~/Library/LaunchAgents/x.plist", "write"),
		deny("/opt/homebrew/bin/terraform", "exec"), deny("/**/*.pem", "read"),
	} {
		in := CheckInput{All: true, Home: home, Fold: true, IsDir: func(string) bool { return false }, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{r}}}
		if cs := CheckRules(in); hasError(cs) || checkCodes(cs, CheckWarning)["subtree_changes"] {
			t.Errorf("%v %v: %+v", r.Paths, r.Ops, cs)
		}
	}
	// Exec deny on a script: may only watch for all programs.
	in = CheckInput{All: true, Home: home, BlockAll: true, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{deny("~/bin/*.sh", "exec")}}}
	if cs := CheckRules(in); !checkCodes(cs, CheckWarning)["exec_script"] {
		t.Errorf("exec script: %+v", cs)
	}
}

// The checks stay fast on the largest card: 256 rules, 1024 paths.
func TestCheckRulesBounded(t *testing.T) {
	var rules []FsRule
	for i := 0; i < 256; i++ {
		var ps []string
		for j := 0; j < 4; j++ {
			ps = append(ps, fmt.Sprintf("~/p%d/**/*.x%d", i, j), fmt.Sprintf("/**/n%d-%d", i, j))
		}
		rules = append(rules, FsRule{Action: engine.ActionDeny, Paths: ps[:4], Ops: []string{"read"}})
	}
	in := CheckInput{All: true, Home: home, Put: RuleCardPut{Rules: rules}}
	start := time.Now()
	CheckRules(in)
	// The bound catches the old O(n²·p²) cost (20 s); it is not a benchmark.
	if d := time.Since(start); d > 2*time.Second*raceSlowdown {
		t.Errorf("256 rules: %v", d)
	}
	// Over the path limit: one error, no other work.
	big := []FsRule{{Action: engine.ActionDeny, Paths: make([]string, MaxCardPaths+1), Ops: []string{"read"}}}
	for i := range big[0].Paths {
		big[0].Paths[i] = fmt.Sprintf("~/f%d", i)
	}
	if cs := CheckRules(CheckInput{Home: home, Put: RuleCardPut{Rules: big}}); len(cs) != 1 || cs[0].Code != "too_many_paths" {
		t.Errorf("too many paths: %+v", cs)
	}
}

// E1 (H1): the safety checks never refuse a file at load. The reviewer's
// files (Watch and Off cards with error checks) parse, push and compile
// unchanged; the same rules in Block run as Watch (Demoted) and are
// refused on write (WriteChecks, SetRules); other cards are not touched.
func TestChecksE1(t *testing.T) {
	const tool = `{"id":"a","rules":[{"path":"/usr/local/bin/a"}],`
	shadowEtc := `{"version":1,"profiles":[` + tool + `"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["/etc/**"]}]}]}`
	offConfig := `{"version":1,"profiles":[` + tool + `"fs_rules":[{"action":"deny","paths":["~/.config/**"],"ops":["write"]}]}]}`
	shadowLock := `{"version":1,"all_programs":{"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["/**/*.lock"],"ops":["delete"]}]}}`
	a := engine.Identity{Path: "/usr/local/bin/a"}
	other := engine.Identity{Path: "/usr/bin/vim"}
	cases := []struct {
		src, card, path, op string
		id                  engine.Identity
		watch               string // the decision as written (Watch: would_deny; Off: observe)
	}{
		{shadowEtc, "a", "/etc/hosts", "open", a, engine.ResultWouldDeny},
		{offConfig, "a", home + "/.config/x/y.json", "write", a, engine.ResultObserve},
		{shadowLock, AllID, "/Users/me/p/f.lock", "unlink", other, engine.ResultWouldDeny},
	}
	for _, c := range cases {
		access := ""
		if c.op == "write" {
			c.op, access = "open", "write"
		}
		f, err := Parse([]byte(c.src))
		if err != nil {
			t.Fatalf("parse %s: %v", c.src, err)
		}
		var ls Layers
		if _, err := ls.Apply([]byte(`{"uid":501,"home":"` + home + `","file":` + c.src + `}`)); err != nil {
			t.Fatalf("push %s: %v", c.src, err)
		}
		l, err := Compile(f, Options{Home: home})
		if err != nil || len(l.Demoted()) != 0 {
			t.Fatalf("compile %s: %v %v", c.src, err, l.Demoted())
		}
		prof := l.ProfileID(c.id)
		if d := l.FsOpFor(prof, c.id, c.path, c.op, access); d.Block || d.Result != c.watch {
			t.Errorf("%s: %+v", c.src, d)
		}
		if d := ls.Get(501).FsOpFor(prof, c.id, c.path, c.op, access); d.Block || d.Result != c.watch {
			t.Errorf("push %s: %+v", c.src, d)
		}
		if err := WriteChecks(nil, f, home, false); err != nil {
			t.Errorf("write %s: %v", c.src, err)
		}
		// The same rules in Block: demoted at load, refused on write.
		blk := strings.Replace(c.src, `"fs_enforcement_mode":"shadow",`, "", 1)
		blk = strings.Replace(blk, `"fs_rules"`, `"fs_enforcement_mode":"enforce","fs_rules"`, 1)
		bf, err := Parse([]byte(blk))
		if err != nil {
			t.Fatalf("parse block %s: %v", blk, err)
		}
		bl, err := Compile(bf, Options{Home: home})
		if err != nil || bl.Demoted()[c.card] == "" {
			t.Fatalf("block %s: %v %v", blk, err, bl.Demoted())
		}
		if d := bl.FsOpFor(prof, c.id, c.path, c.op, access); d.Block || d.Result != engine.ResultWouldDeny {
			t.Errorf("block %s: %+v", blk, d)
		}
		if bl.AllFsEnforcing() || bl.AnyFsEnforcing() {
			t.Errorf("block %s still enforces", blk)
		}
		var ce *ChecksError
		if err := WriteChecks(nil, bf, home, false); !errors.As(err, &ce) || ce.Card != c.card {
			t.Errorf("write block %s: %v", blk, err)
		}
		// Stored already: a write that keeps the card is not refused.
		if err := WriteChecks(bf, bf, home, false); err != nil {
			t.Errorf("unchanged %s: %v", blk, err)
		}
		page := RulesOf([]byte(blk), RulesOptions{Home: home})
		card := page.AllPrograms
		if c.card != AllID {
			card = page.Programs[0]
		}
		if page.FileState != "ok" || card.Mode != ModeBlock || card.Demoted == "" || !hasError(card.Warnings) {
			t.Errorf("page %s: %s %+v", blk, page.FileState, card)
		}
		id := c.card
		put := RuleCardPut{Mode: ModeBlock, Rules: card.Rules}
		if _, err := SetRules([]byte(blk), id, put, RulesOptions{Home: home}); !errors.As(err, &ce) {
			t.Errorf("set block %s: %v", blk, err)
		}
		put.Mode = ModeWatch
		if _, err := SetRules([]byte(blk), id, put, RulesOptions{Home: home}); err != nil {
			t.Errorf("set watch %s: %v", blk, err)
		}
	}
	// A demoted card does not touch the other cards and settings.
	mixed := `{"version":1,"profiles":[` + tool + `"capture_bodies":true,"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["/etc/**"]}]},
		{"id":"b","rules":[{"path":"/usr/local/bin/b"}],"exclude_paths":["/tmp"],"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"]}]}],
		"default_profile":{"exclude_hosts":["x.example"]},"sensitive_paths":["/srv/keys"]}`
	f, err := Parse([]byte(mixed))
	if err != nil {
		t.Fatal(err)
	}
	l, err := Compile(f, Options{Home: home})
	if err != nil || len(l.Demoted()) != 1 || l.Demoted()["a"] == "" {
		t.Fatalf("mixed: %v %v", err, l.Demoted())
	}
	b := engine.Identity{Path: "/usr/local/bin/b"}
	if d := l.FsOpFor("b", b, home+"/.ssh/id_rsa", "open", "read"); !d.Block {
		t.Errorf("other card: %+v", d)
	}
	if !l.FsEnforcing("b") || l.FsEnforcing("a") || !l.Flow(a, "api.example").CaptureBodies || !l.IsSensitive("/srv/keys/k") ||
		l.Fs(b, "/tmp/x", "write", "").Matched || l.Flow(other, "x.example").Matched {
		t.Error("a demoted card changed other settings")
	}
	if f.Profiles[0].FsEnforcementMode != engine.ModeEnforce {
		t.Error("Compile changed the file")
	}
}

// E2: the checks of a card run once per distinct input.
func TestChecksCached(t *testing.T) {
	resetCheckCache()
	in := CheckInput{Home: home, Put: RuleCardPut{Mode: ModeBlock, Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{"/"}, Ops: []string{"write"}}}}}
	a := CheckRules(in)
	a[0].Message = "changed"
	*a[0].Rule = 9
	b := CheckRules(in)
	if b[0].Message == "changed" || *b[0].Rule != 0 || len(checkCache.m) != 1 {
		t.Fatalf("cache: %+v %d", b, len(checkCache.m))
	}
	// IsDir answers are part of the key.
	dir := false
	in = CheckInput{Home: home, IsDir: func(string) bool { return dir }, Put: RuleCardPut{Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{"~/code"}, Ops: []string{"rename"}}}}}
	if checkCodes(CheckRules(in), CheckWarning)["subtree_changes"] {
		t.Fatal("not a folder")
	}
	dir = true
	if !checkCodes(CheckRules(in), CheckWarning)["subtree_changes"] {
		t.Fatal("folder: stale cache")
	}
	for i := 0; i < checkCacheSize*2; i++ {
		CheckRules(CheckInput{Put: RuleCardPut{Rules: []FsRule{{Action: engine.ActionDeny, Paths: []string{fmt.Sprintf("~/f%d", i)}, Ops: []string{"read"}}}}})
	}
	if len(checkCache.m) != checkCacheSize || len(checkCache.order) != checkCacheSize {
		t.Fatalf("bound: %d %d", len(checkCache.m), len(checkCache.order))
	}
}

// K7: a bare interpreter would put every program it runs in one profile:
// refused; with its script, the profile matches the script too.
func TestRuleForInterpreter(t *testing.T) {
	for _, id := range []engine.Identity{
		{Path: "/opt/homebrew/bin/node", SigningID: "node"},
		{SigningID: "node"},
		{Path: "/usr/bin/python3.12"},
		{SigningID: "com.apple.python3"},
		{Path: "/bin/zsh", SigningID: "com.apple.zsh"},
	} {
		if _, _, err := AddProgram(nil, id, "", false); !errors.Is(err, ErrInterpreter) {
			t.Errorf("%+v: %v", id, err)
		}
	}
	r, name, err := RuleFor(engine.Identity{Path: "/opt/homebrew/bin/node", SigningID: "node", Script: "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js"})
	if err != nil || r.SigningID != "node" || r.ScriptGlob != "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js" || name != "gemini.js" {
		t.Fatalf("script: %+v %q %v", r, name, err)
	}
	if _, _, err := RuleFor(engine.Identity{Path: "/usr/local/bin/nodemon"}); err != nil {
		t.Fatalf("not an interpreter: %v", err)
	}
}

// K15: adding rules must not start capture of a program the default
// profile skips.
func TestAddProgramRespectsDefault(t *testing.T) {
	vim := engine.Identity{Path: "/usr/bin/vim"}
	for _, src := range []string{
		`{"version":1,"default_profile":{"disabled":true}}`,
		`{"version":1,"default_profile":{"exclude_apps":[{"path":"/usr/bin/vim"}]}}`,
	} {
		if _, _, err := AddProgram([]byte(src), vim, "", false); !errors.Is(err, ErrNotEditable) {
			t.Errorf("%s: %v", src, err)
		}
	}
	if _, id, err := AddProgram([]byte(`{"version":1,"default_profile":{"exclude_apps":[{"path":"/usr/bin/nano"}]}}`), vim, "", false); err != nil || id == "" {
		t.Fatalf("other program: %v", err)
	}
}
