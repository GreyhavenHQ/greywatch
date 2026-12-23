package api

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

const rulesHome = "/Users/me"

func rulesEnv(t *testing.T) *env {
	return newEnv(t, func(c *Config) {
		c.Home = rulesHome
		c.FsBlock = func() (bool, bool) { return true, false }
	})
}

func decodeAs[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return v
}

// The rules page: read, add a program, save, unsafe save,
// all programs, delete.
func TestRulesAPI(t *testing.T) {
	e := rulesEnv(t)
	code, body := e.do(t, "GET", "/v1/rules", nil)
	page := decodeAs[profile.RulesPage](t, body)
	if code != 200 || page.FileState != "missing" || page.AllPrograms.ID != "all" || len(page.Presets) != 4 ||
		page.Capabilities.BlockAll || !page.Capabilities.BlockPrograms || page.Home != rulesHome {
		t.Fatalf("empty: %d %s", code, body)
	}
	if err := e.st.Write(&store.Batch{Procs: []store.ProcRow{
		{Session: "b:20:1", TS: ms(t0), PID: 20, Path: "/Users/me/.local/share/claude/versions/2.1.0", SigningID: "com.anthropic.claude-code"},
	}}); err != nil {
		t.Fatal(err)
	}
	// Block this: a new rules: profile for the program.
	code, body = e.do(t, "POST", "/v1/rules/programs", RulesProgramAdd{PID: 20, Session: "b:20:1"})
	c := decodeAs[profile.RuleCard](t, body)
	if code != 200 || c.ID != "rules:com.anthropic.claude-code" || !c.Created || c.Agent != "claude-code" || c.Mode != "off" || e.changed.Load() != 1 {
		t.Fatalf("add: %d %s", code, body)
	}
	// K7: a bare interpreter is refused.
	if code, body := e.do(t, "POST", "/v1/rules/programs", RulesProgramAdd{SigningID: "node", Path: "/opt/homebrew/bin/node"}); code != 422 || !strings.Contains(string(body), `"interpreter"`) {
		t.Fatalf("interpreter: %d %s", code, body)
	}
	// Again: the same profile, nothing written.
	code, body = e.do(t, "POST", "/v1/rules/programs", RulesProgramAdd{SigningID: "com.anthropic.claude-code"})
	if c2 := decodeAs[profile.RuleCard](t, body); code != 200 || c2.ID != c.ID || e.changed.Load() != 1 {
		t.Fatalf("add again: %d %s", code, body)
	}
	if code, _ := e.do(t, "POST", "/v1/rules/programs", RulesProgramAdd{PID: 21, Session: "b:20:1"}); code != 409 {
		t.Fatalf("pid mismatch: %d", code)
	}
	put := profile.RuleCardPut{
		Mode: "block", Presets: []string{"secrets"}, PresetFolders: []string{},
		Rules: []profile.FsRule{{Action: engine.ActionDeny, Paths: []string{"~/Documents/private"}, Ops: []string{"read"}}},
	}
	code, body = e.do(t, "PUT", "/v1/rules/programs/"+strings.ReplaceAll(c.ID, ":", "%3A"), put)
	c = decodeAs[profile.RuleCard](t, body)
	if code != 200 || c.Mode != "block" || len(c.Rules) != 1 || c.Compiled[0].Origin != "custom" || e.changed.Load() != 2 {
		t.Fatalf("put: %d %s", code, body)
	}
	// Unsafe: refused with the checks.
	bad := profile.RuleCardPut{Mode: "block", Rules: []profile.FsRule{{Action: engine.ActionDeny, Paths: []string{"/"}, Ops: []string{"delete", "rename"}}}}
	code, body = e.do(t, "PUT", "/v1/rules/programs/"+c.ID, bad)
	re := decodeAs[RulesError](t, body)
	if code != 422 || re.Code != "unsafe_rules" || len(re.Checks) == 0 || e.changed.Load() != 2 {
		t.Fatalf("unsafe: %d %s", code, body)
	}
	if code, body := e.do(t, "PUT", "/v1/rules/programs/nope", put); code != 404 {
		t.Fatalf("unknown: %d %s", code, body)
	}
	if code, body := e.do(t, "PUT", "/v1/rules/programs/"+c.ID, map[string]any{"mode": "block", "bogus": 1}); code != 400 {
		t.Fatalf("unknown field: %d %s", code, body)
	}
	// All programs: Watch only on this OS (warning), saved.
	allPut := profile.RuleCardPut{Mode: "block", Presets: []string{"persistence"}}
	code, body = e.do(t, "PUT", "/v1/rules/all", allPut)
	a := decodeAs[profile.RuleCard](t, body)
	if code != 200 || a.ID != "all" || a.Mode != "block" || !hasCheck(a.Warnings, "block_all_unavailable") {
		t.Fatalf("all: %d %s", code, body)
	}
	_, body = e.do(t, "GET", "/v1/rules", nil)
	if page = decodeAs[profile.RulesPage](t, body); page.FileState != "ok" || len(page.Programs) != 1 || page.AllPrograms.Mode != "block" {
		t.Fatalf("page: %s", body)
	}
	// The saved file compiles for capture.
	data, _ := os.ReadFile(e.layer)
	f, err := profile.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.Compile(f, profile.Options{Home: rulesHome}); err != nil {
		t.Fatal(err)
	}
	// Delete: the page-made profile goes.
	if code, _ := e.do(t, "DELETE", "/v1/rules/programs/"+c.ID, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if data, _ := os.ReadFile(e.layer); strings.Contains(string(data), "rules:") {
		t.Fatalf("after delete: %s", data)
	}
	// An invalid file: reads say so, writes are refused.
	if err := os.WriteFile(e.layer, []byte(`{"version": 7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, body = e.do(t, "GET", "/v1/rules", nil)
	if p := decodeAs[profile.RulesPage](t, body); p.FileState != "invalid" {
		t.Fatalf("invalid: %s", body)
	}
	if code, _ := e.do(t, "PUT", "/v1/rules/all", allPut); code != 409 {
		t.Fatalf("invalid put: %d", code)
	}
}

func hasCheck(cs []profile.RuleCheck, code string) bool {
	for _, c := range cs {
		if c.Code == code {
			return true
		}
	}
	return false
}

// The preview over stored events: the program and its children (not a
// child another profile owns), both sides of a rename, all programs with
// an except.
func TestRulesPreview(t *testing.T) {
	e := rulesEnv(t)
	layer := `{"version":1,"profiles":[
		{"id":"agent","rules":[{"path":"/usr/local/bin/agent"}]},
		{"id":"other","rules":[{"path":"/usr/local/bin/other"}]}]}`
	if err := os.WriteFile(e.layer, []byte(layer), 0o600); err != nil {
		t.Fatal(err)
	}
	at := func(m int) int64 { return ms(t0.Add(time.Duration(m) * time.Minute)) }
	if err := e.st.Write(&store.Batch{
		Procs: []store.ProcRow{
			{Session: "b:1:1", TS: at(0), PID: 1, Path: "/usr/local/bin/agent"},
			{Session: "b:2:1", TS: at(1), PID: 2, Path: "/bin/zsh", ParentSession: "b:1:1"},
			{Session: "b:3:1", TS: at(2), PID: 3, Path: "/bin/cat", ParentSession: "b:2:1"},
			{Session: "b:4:1", TS: at(3), PID: 4, Path: "/usr/local/bin/other", ParentSession: "b:2:1"},
			{Session: "b:5:1", TS: at(4), PID: 5, Path: "/bin/cat", ParentSession: "b:4:1"},
			{Session: "b:6:1", TS: at(5), PID: 6, Path: "/usr/bin/vim"},
		},
		Fs: []store.FsRow{
			{TS: at(10), Session: "b:3:1", Op: "open", Access: "read", Path: rulesHome + "/.ssh/id_ed25519", Result: "observe", Sensitive: true, Origin: store.Origin{Exe: "com.apple.cat"}},
			{TS: at(11), Session: "b:2:1", Op: "unlink", Path: rulesHome + "/Documents/a.pdf", Result: "observe", Origin: store.Origin{Exe: "com.apple.zsh"}},
			{TS: at(12), Session: "b:2:1", Op: "unlink", Path: rulesHome + "/src/x.go", Result: "observe", Origin: store.Origin{Exe: "com.apple.zsh"}},
			{TS: at(13), Session: "b:1:1", Op: "rename", Path: "/private/tmp/x", TargetPath: rulesHome + "/.zshrc", Result: "observe"},
			{TS: at(14), Session: "b:5:1", Op: "open", Access: "read", Path: rulesHome + "/.ssh/id_rsa", Result: "observe", Sensitive: true},
			{TS: at(15), Session: "b:6:1", Op: "write", Path: rulesHome + "/notes/a.md", Result: "observe"},
			{TS: at(16), Session: "b:1:1", Op: "write", Path: rulesHome + "/proj/main.go", Result: "observe"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	card := profile.RuleCardPut{Mode: "block", Presets: []string{"secrets", "persistence", "deletes"}, PresetFolders: []string{"~/src"}}
	q := RulesPreview{Target: json.RawMessage(`"agent"`), Card: card, From: at(-60), To: at(60)}
	code, body := e.do(t, "POST", "/v1/rules/preview", q)
	res := decodeAs[RulesPreviewResult](t, body)
	// Members: agent, zsh, cat (not other's tree). Ops checked: 5 rows.
	if code != 200 || res.Programs != 3 || res.TotalOpsChecked != 5 || res.WouldBlock != 3 || res.WouldAllowByRule != 1 {
		t.Fatalf("program: %d %s", code, body)
	}
	got := map[string]string{}
	for _, it := range res.Items {
		got[it.Path] = it.Result + "/" + it.RuleOrigin
	}
	want := map[string]string{
		rulesHome + "/.ssh/id_ed25519": "deny/secrets", rulesHome + "/Documents/a.pdf": "deny/deletes",
		rulesHome + "/src/x.go": "allow/deletes", "/private/tmp/x": "deny/persistence",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %q, want %q (%s)", p, got[p], w, body)
		}
	}
	if !hasCheck(res.Checks, "essential_hits") || res.Coverage.ReadsRecorded != "sensitive_only" {
		t.Fatalf("checks: %s", body)
	}
	// Paging.
	q.Limit = 2
	_, body = e.do(t, "POST", "/v1/rules/preview", q)
	p1 := decodeAs[RulesPreviewResult](t, body)
	q.After = p1.Next
	_, body = e.do(t, "POST", "/v1/rules/preview", q)
	p2 := decodeAs[RulesPreviewResult](t, body)
	if len(p1.Items) != 2 || p1.Next == "" || len(p2.Items) != 2 || p2.Items[0].TS >= p1.Items[1].TS {
		t.Fatalf("paging: %+v / %+v", p1.Items, p2.Items)
	}

	// A program target by identity, owned by no profile: a new profile.
	q = RulesPreview{Target: json.RawMessage(`{"path":"/usr/bin/vim"}`), Card: profile.RuleCardPut{
		Mode:  "watch",
		Rules: []profile.FsRule{{Action: engine.ActionDeny, Paths: []string{"~/notes"}, Ops: []string{"write"}}},
	}, From: at(-60), To: at(60)}
	_, body = e.do(t, "POST", "/v1/rules/preview", q)
	if r := decodeAs[RulesPreviewResult](t, body); r.Programs != 1 || r.WouldBlock != 1 || r.TotalOpsChecked != 1 {
		t.Fatalf("vim: %s", body)
	}

	// All programs: every row; except by the process's own identity.
	q = RulesPreview{Target: json.RawMessage(`"all"`), Card: profile.RuleCardPut{Mode: "watch", Rules: []profile.FsRule{
		{Action: engine.ActionDeny, Paths: []string{"~/notes", "~/.ssh"}, Ops: []string{"read", "write"}, Except: []engine.MatchRule{{Path: "/usr/bin/vim"}}},
	}}, From: at(-60), To: at(60)}
	_, body = e.do(t, "POST", "/v1/rules/preview", q)
	if r := decodeAs[RulesPreviewResult](t, body); r.TotalOpsChecked != 7 || r.WouldBlock != 2 || r.Programs != 0 {
		t.Fatalf("all: %s", body)
	}
	// Checks only: the draft's chain and checks, no scan.
	q = RulesPreview{Target: json.RawMessage(`"agent"`), Card: profile.RuleCardPut{Mode: "block", Rules: []profile.FsRule{
		{Action: engine.ActionDeny, Paths: []string{"/"}, Ops: []string{"delete"}},
	}}, ChecksOnly: true, From: at(-60), To: at(60)}
	_, body = e.do(t, "POST", "/v1/rules/preview", q)
	if r := decodeAs[RulesPreviewResult](t, body); r.TotalOpsChecked != 0 || r.Programs != 0 || len(r.Compiled) != 1 || !hasCheck(r.Checks, "broad_deny") {
		t.Fatalf("checks only: %s", body)
	}
	// The process search stops with its context (the time budget).
	{
		f, _ := profile.Parse([]byte(layer))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := e.srv.members(ctx, f, targetOf(f.Profiles[0]), at(-60), at(60)); err == nil {
			t.Error("members ignored its context")
		}
	}
	// Errors.
	for _, bad := range []RulesPreview{
		{Target: json.RawMessage(`"nope"`), Card: card},
		{Target: json.RawMessage(`"agent"`), Card: profile.RuleCardPut{Mode: "block", Presets: []string{"deletes"}}},
		{Target: json.RawMessage(`{"bogus":1}`), Card: card},
		{Target: json.RawMessage(`"agent"`), Card: card, From: at(10), To: at(5)},
	} {
		if code, body := e.do(t, "POST", "/v1/rules/preview", bad); code < 400 {
			t.Errorf("accepted %s: %d %s", bad.Target, code, body)
		}
	}
}

// AI requests read and preview, never write.
func TestRulesAIGate(t *testing.T) {
	for route, ok := range map[string]bool{
		"GET /v1/rules": true, "POST /v1/rules/preview": true,
		"PUT /v1/rules/all": false, "POST /v1/rules/programs": false,
		"PUT /v1/rules/programs/{id}": false, "DELETE /v1/rules/programs/{id}": false,
	} {
		if _, allowed := aiAllowed[route]; allowed != ok {
			t.Errorf("%s: AI allowed = %v", route, allowed)
		}
	}
}

// The SQL narrowing never drops a row a rule decides: emulate each group's
// predicate in Go on paths from every preset and custom globs.
func TestScanGroupsKeepDecidedRows(t *testing.T) {
	custom := []profile.FsRule{{Action: engine.ActionDeny, Paths: []string{"/**/*.pem", "~/a/{b,c}/*.key", "~/x/**", "/etc/hosts"}, Ops: []string{"write"}}}
	for _, all := range []bool{false, true} {
		rules, err := profile.CompileChain(profile.ChainInput{All: all, Custom: custom, Presets: profile.PresetOrder, Folders: []string{"~/src"}, Agent: "claude-code", Home: rulesHome})
		if err != nil {
			t.Fatal(err)
		}
		groups, targets, any := scanGroups(rules, rulesHome, false)
		if any || !targets {
			t.Fatalf("all=%v: any %v targets %v", all, any, targets)
		}
		m := profile.NewFsMatcher(rules, rulesHome, false)
		var paths []string
		for _, r := range rules {
			for _, p := range r.Paths {
				p = strings.Replace(p, "~/", rulesHome+"/", 1)
				p = strings.NewReplacer("**", "q/r", "*", "Default", "{b,c}", "b").Replace(p)
				paths = append(paths, p, p+"/inner")
			}
		}
		for _, p := range paths {
			for op := range wireOps {
				for _, wop := range wireOps[op] {
					i, _ := m.Decide(engine.Identity{}, p, "", wop, "readwrite")
					if i < 0 {
						continue
					}
					if !selects(groups, p, wop) {
						t.Errorf("all=%v: %s %s (rule %d %v) not selected", all, wop, p, i, rules[i].Paths)
					}
				}
			}
		}
	}
}

func selects(groups []store.FsScanGroup, p, op string) bool {
	dir, name := p[:strings.LastIndexByte(p, '/')+1], p[strings.LastIndexByte(p, '/')+1:]
	for _, g := range groups {
		if len(g.Ops) > 0 && !hasAny(g.Ops, op) {
			continue
		}
		in := len(g.Ranges)+len(g.Dirs) == 0
		for _, r := range g.Ranges {
			in = in || (dir >= r[0] && dir < r[1])
		}
		for _, d := range g.Dirs {
			in = in || dir == d
		}
		for _, gl := range g.Globs {
			in = in || sqlGlobMatch(gl, dir)
		}
		if !in {
			continue
		}
		if g.Name != "" {
			if !sqlGlobMatch(g.Name, name) {
				continue
			}
		}
		return true
	}
	return false
}

// sqlGlobMatch is SQLite's GLOB: "*" any run (across "/"), "?" one
// character, "[...]" a class.
func sqlGlobMatch(pat, s string) bool {
	var re strings.Builder
	re.WriteString("^")
	for i := 0; i < len(pat); i++ {
		switch c := pat[i]; c {
		case '*':
			re.WriteString("(?s:.*)")
		case '?':
			re.WriteString("(?s:.)")
		case '[':
			j := strings.IndexByte(pat[i+1:], ']')
			re.WriteString("[" + regexp.QuoteMeta(pat[i+1:i+1+j]) + "]")
			i += j + 1
		default:
			re.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	re.WriteString("$")
	return regexp.MustCompile(re.String()).MatchString(s)
}

// E1: the safety checks refuse a Block card on write (PUT /v1/profiles,
// rules PUTs); a Watch card with an error check is saved with it as a
// warning. A stored Block card that fails runs as Watch (demoted): the
// file stays "ok", and body capture, the preview, the Files page and
// edits of other cards work.
func TestRulesUnsafeFile(t *testing.T) {
	e := rulesEnv(t)
	watch := `{"version":1,"profiles":[{"id":"a","rules":[{"path":"/usr/local/bin/a"}]}],
		"all_programs":{"fs_enforcement_mode":"shadow","fs_rules":[{"action":"deny","paths":["/Users/me/Library/Caches"],"ops":["delete"]}]}}`
	if code, body := e.do(t, "PUT", "/v1/profiles", Profiles{File: json.RawMessage(watch)}); code != 200 || e.changed.Load() != 1 {
		t.Fatalf("put watch: %d %s", code, body)
	}
	_, body := e.do(t, "GET", "/v1/rules", nil)
	page := decodeAs[profile.RulesPage](t, body)
	if page.FileState != "ok" || page.AllPrograms.Demoted != "" || !hasCheck(page.AllPrograms.Warnings, "atomic_save") || hasError(page.AllPrograms.Warnings) {
		t.Fatalf("watch page: %s", body)
	}
	unsafe := strings.Replace(watch, `"shadow"`, `"enforce"`, 1)
	code, body := e.do(t, "PUT", "/v1/profiles", Profiles{File: json.RawMessage(unsafe)})
	if re := decodeAs[RulesError](t, body); code != 422 || re.Code != "unsafe_rules" || !hasCheck(re.Checks, "atomic_save") || e.changed.Load() != 1 {
		t.Fatalf("put profiles: %d %s", code, body)
	}
	// A hand edit: the card is demoted, the file is ok.
	if err := os.WriteFile(e.layer, []byte(unsafe), 0o600); err != nil {
		t.Fatal(err)
	}
	_, body = e.do(t, "GET", "/v1/rules", nil)
	page = decodeAs[profile.RulesPage](t, body)
	if page.FileState != "ok" || page.AllPrograms.Mode != "block" || !strings.Contains(page.AllPrograms.Demoted, "Library/Caches") ||
		len(page.Programs) != 1 || !page.AllPrograms.Editable || !hasCheck(page.AllPrograms.Warnings, "atomic_save") {
		t.Fatalf("get: %s", body)
	}
	// The rest works: an edit of another card, PUT /v1/profiles that
	// keeps the stored card, body capture, the preview, the Files page.
	if code, body := e.do(t, "PUT", "/v1/rules/programs/a", profile.RuleCardPut{Mode: "watch", Presets: []string{"secrets"}}); code != 200 {
		t.Fatalf("other edit: %d %s", code, body)
	}
	data, _ := os.ReadFile(e.layer)
	if code, body := e.do(t, "PUT", "/v1/profiles", Profiles{File: json.RawMessage(data)}); code != 200 {
		t.Fatalf("put same: %d %s", code, body)
	}
	if code, body := e.do(t, "GET", "/v1/capture", nil); code != 200 {
		t.Fatalf("capture: %d %s", code, body)
	}
	if code, body := e.do(t, "POST", "/v1/rules/preview", RulesPreview{Target: json.RawMessage(`"all"`), Card: cardPut(page.AllPrograms), ChecksOnly: true}); code != 200 || !hasError(decodeAs[RulesPreviewResult](t, body).Checks) {
		t.Fatalf("preview: %d %s", code, body)
	}
	if code, body := e.do(t, "POST", "/v1/rules/preview", RulesPreview{Target: json.RawMessage(`"a"`), Card: profile.RuleCardPut{Mode: "watch", Presets: []string{"secrets"}}}); code != 200 {
		t.Fatalf("preview scan: %d %s", code, body)
	}
	if code, body := e.do(t, "GET", "/v1/files/sensitive", nil); code != 200 {
		t.Fatalf("files: %d %s", code, body)
	}
	// Saving the card in Block is refused; the fix (Watch) is taken.
	if code, _ := e.do(t, "PUT", "/v1/rules/all", cardPut(page.AllPrograms)); code != 422 {
		t.Fatalf("block save: %d", code)
	}
	fix := cardPut(page.AllPrograms)
	fix.Mode = "watch"
	if code, body := e.do(t, "PUT", "/v1/rules/all", fix); code != 200 {
		t.Fatalf("fix: %d %s", code, body)
	}
	_, body = e.do(t, "GET", "/v1/rules", nil)
	if page := decodeAs[profile.RulesPage](t, body); page.FileState != "ok" || page.AllPrograms.Demoted != "" {
		t.Fatalf("after fix: %s", body)
	}
}

func hasError(cs []profile.RuleCheck) bool {
	for _, c := range cs {
		if c.Level == profile.CheckError {
			return true
		}
	}
	return false
}

// K14: an alternation with "/" narrows by folder only; with case folding,
// a non-ASCII pattern is not narrowed (SQLite folds ASCII only).
func TestScanGroupsBracesAndUnicode(t *testing.T) {
	rules, err := profile.CompileChain(profile.ChainInput{Custom: []profile.FsRule{
		{Action: engine.ActionDeny, Paths: []string{"~/proj/**/{.env,secrets/*.pem}"}, Ops: []string{"read"}},
	}, Home: rulesHome})
	if err != nil {
		t.Fatal(err)
	}
	groups, _, all := scanGroups(rules, rulesHome, false)
	if all {
		t.Fatal("not narrowed")
	}
	m := profile.NewFsMatcher(rules, rulesHome, false)
	for _, p := range []string{rulesHome + "/proj/a/.env", rulesHome + "/proj/a/secrets/k.pem"} {
		if i, _ := m.Decide(engine.Identity{}, p, "", "open", "read"); i < 0 {
			t.Fatalf("%s not decided", p)
		}
		if !selects(groups, p, "open") {
			t.Errorf("%s not selected", p)
		}
	}
	rules, _ = profile.CompileChain(profile.ChainInput{Custom: []profile.FsRule{
		{Action: engine.ActionDeny, Paths: []string{"/Users/JÖRG/x"}, Ops: []string{"read"}},
	}, Home: rulesHome})
	if _, _, all := scanGroups(rules, rulesHome, true); !all {
		t.Error("non-ASCII folded pattern narrowed")
	}
}

func cardPut(c profile.RuleCard) profile.RuleCardPut {
	return profile.RuleCardPut{Mode: c.Mode, Presets: c.Presets, PresetFolders: c.PresetFolders, Rules: c.Rules}
}

// rules.programs.post with a card: the card and its rules
// in one change; a program with a card keeps it; a refused card adds
// nothing.
func TestAddProgramWithCard(t *testing.T) {
	e := newEnv(t, nil)
	add := RulesProgramAdd{SigningID: "com.example.y", Card: &profile.RuleCardPut{Mode: "watch", Presets: []string{"secrets"}}}
	code, body := e.do(t, "POST", "/v1/rules/programs", add)
	c := decodeAs[profile.RuleCard](t, body)
	if code != 200 || c.ID != "rules:com.example.y" || !c.Created || c.Mode != "watch" || len(c.Presets) != 1 || e.changed.Load() != 1 {
		t.Fatalf("add: %d %s", code, body)
	}
	add.Card = &profile.RuleCardPut{Mode: "watch", Presets: []string{"persistence", "secrets"}}
	code, body = e.do(t, "POST", "/v1/rules/programs", add)
	if c := decodeAs[profile.RuleCard](t, body); code != 200 || len(c.Presets) != 1 || e.changed.Load() != 1 {
		t.Fatalf("existing card changed: %d %s", code, body)
	}
	bad := RulesProgramAdd{SigningID: "com.example.z", Card: &profile.RuleCardPut{
		Mode:  "block",
		Rules: []profile.FsRule{{Action: engine.ActionDeny, Paths: []string{"/"}, Ops: []string{"delete", "rename"}}},
	}}
	if code, body := e.do(t, "POST", "/v1/rules/programs", bad); code != 422 || !strings.Contains(string(body), "unsafe_rules") {
		t.Fatalf("unsafe: %d %s", code, body)
	}
	if b, _ := os.ReadFile(e.layer); strings.Contains(string(b), "com.example.z") || e.changed.Load() != 1 {
		t.Fatalf("refused card added a profile: %s", b)
	}
}
