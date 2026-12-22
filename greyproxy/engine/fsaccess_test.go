// engine/fsaccess_test.go
package engine

import (
	"strings"
	"testing"
)

func TestFsOpClass(t *testing.T) {
	cases := []struct{ op, access, want string }{
		{"open", "read", "read"},
		{"open", "write", "write"},
		{"open", "readwrite", "readwrite"}, // exercises both classes; opAny matches read OR write rules
		{"open", "", "read"},               // defensive: access omitted → read
		{"write", "", "write"},
		{"truncate", "", "write"},
		{"create", "", "create"},
		{"mkdir", "", "create"},
		{"symlink", "", "create"},
		{"link", "", "create"},
		{"unlink", "", "delete"},
		{"rename", "", "rename"},
		{"setattr", "", "setattr"},
		{"exec", "", "exec"},
		{"bogus", "", ""},
	}
	for _, c := range cases {
		if got := FsOpClass(c.op, c.access); got != c.want {
			t.Errorf("FsOpClass(%q,%q) = %q, want %q", c.op, c.access, got, c.want)
		}
	}
}

func TestValidateFsAccessRules(t *testing.T) {
	ok := []FsAccessRule{
		{Action: ActionDeny, Paths: []string{"~/.ssh"}, Ops: []string{"read"}},
		{Action: ActionAllow, Paths: []string{"/tmp/**"}},
		{Action: ActionDeny}, // empty fields = any; valid at engine level
		{Action: ActionDeny, Paths: []string{"~/Downloads"}, Ops: []string{"exec"}},
	}
	if err := ValidateFsAccessRules(ok); err != nil {
		t.Fatalf("valid rules rejected: %v", err)
	}

	bad := []struct {
		name  string
		rules []FsAccessRule
		want  string
	}{
		{"observe action", []FsAccessRule{{Action: ActionObserve}}, "allow or deny"},
		{"bad op", []FsAccessRule{{Action: ActionDeny, Ops: []string{"execute"}}}, "op"},
		{"relative path", []FsAccessRule{{Action: ActionDeny, Paths: []string{"etc/passwd"}}}, "absolute"},
		{"too many rules", make([]FsAccessRule, 257), "too many"},
	}
	for i := range bad[3].rules {
		bad[3].rules[i] = FsAccessRule{Action: ActionDeny}
	}
	for _, c := range bad {
		err := ValidateFsAccessRules(c.rules)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

func fsApp(mode Mode, rules ...FsAccessRule) *Application {
	return &Application{ID: "a1", FsEnforcementMode: mode, FsRules: rules}
}

func fsVerdict(a *Application, accessPath, opClass string) Verdict {
	v, _ := FsRuleMatch(a.FsRules, accessPath, opClass)
	return v
}

// A readwrite open must match a rule naming EITHER read or write: collapsing
// it to one class let deny ops:["read"] miss O_RDWR opens entirely, diverging
// from AUTH enforcement (which strips the read and write bits independently).
func TestFsVerdict_ReadwriteMatchesEitherClass(t *testing.T) {
	readDeny := fsApp(ModeEnforce, FsAccessRule{Action: ActionDeny, Paths: []string{"/secret"}, Ops: []string{"read"}})
	if v := fsVerdict(readDeny, "/secret/f", FsOpClass("open", "readwrite")); v != VerdictDeny {
		t.Errorf("read-deny vs readwrite open: got %v, want deny", v)
	}
	writeDeny := fsApp(ModeEnforce, FsAccessRule{Action: ActionDeny, Paths: []string{"/secret"}, Ops: []string{"write"}})
	if v := fsVerdict(writeDeny, "/secret/f", FsOpClass("open", "readwrite")); v != VerdictDeny {
		t.Errorf("write-deny vs readwrite open: got %v, want deny", v)
	}
	otherDeny := fsApp(ModeEnforce, FsAccessRule{Action: ActionDeny, Paths: []string{"/secret"}, Ops: []string{"delete"}})
	if v := fsVerdict(otherDeny, "/secret/f", FsOpClass("open", "readwrite")); v != VerdictObserve {
		t.Errorf("delete-deny vs readwrite open: got %v, want observe", v)
	}
}

func TestFsVerdict_FirstMatchWins(t *testing.T) {
	a := fsApp(ModeEnforce,
		FsAccessRule{Action: ActionAllow, Paths: []string{"/home/u/.ssh/known_hosts"}},
		FsAccessRule{Action: ActionDeny, Paths: []string{"/home/u/.ssh"}, Ops: []string{"read", "write"}},
	)
	if v := fsVerdict(a, "/home/u/.ssh/known_hosts", "read"); v != VerdictAllow {
		t.Errorf("known_hosts: got %v, want allow (first match wins)", v)
	}
	if v := fsVerdict(a, "/home/u/.ssh/id_rsa", "read"); v != VerdictDeny {
		t.Errorf("id_rsa read: got %v, want deny", v)
	}
	if v := fsVerdict(a, "/home/u/.ssh/id_rsa", "delete"); v != VerdictObserve {
		t.Errorf("id_rsa delete: got %v, want observe (ops don't cover delete)", v)
	}
	if v := fsVerdict(a, "/etc/hosts", "read"); v != VerdictObserve {
		t.Errorf("unmatched path: got %v, want observe", v)
	}
	// Subtree + canonicalization: /home/u/.ssh/../.ssh/id_rsa must still deny.
	if v := fsVerdict(a, "/home/u/.aws/../.ssh/id_rsa", "read"); v != VerdictDeny {
		t.Errorf("dot-dot path: got %v, want deny", v)
	}
}

func TestParseApplications_ValidatesFsRules(t *testing.T) {
	bad := []byte(`{"version":1,"applications":[{"id":"a","name":"a","rules":[],
		"fs_rules":[{"action":"deny","paths":["relative/path"]}]}]}`)
	if _, err := ParseApplications(bad); err == nil {
		t.Fatal("relative fs rule path must fail parse")
	}
	badMode := []byte(`{"version":1,"applications":[{"id":"a","name":"a","rules":[],
		"fs_enforcement_mode":"aggressive"}]}`)
	if _, err := ParseApplications(badMode); err == nil {
		t.Fatal("bad fs_enforcement_mode must fail parse")
	}
	good := []byte(`{"version":1,"applications":[{"id":"a","name":"a","rules":[],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["~/.ssh"],"ops":["read"]}]}]}`)
	if _, err := ParseApplications(good); err != nil {
		t.Fatalf("good fs rules failed parse: %v", err)
	}
}

// An endpoint must not drop a whole payload because it names an op
// class this engine doesn't know: the rule is kept and the unknown class never
// matches. ValidateFsAccessRules still rejects it.
func TestParseApplications_UnknownFsOpClass(t *testing.T) {
	raw := []byte(`{"version":1,"applications":[{"id":"a","name":"a","rules":[],
		"fs_enforcement_mode":"enforce",
		"fs_rules":[{"action":"deny","paths":["/x"],"ops":["future"]},{"action":"deny","paths":["/y"],"ops":["read","future"]}]}]}`)
	s, err := ParseApplications(raw)
	if err != nil {
		t.Fatalf("payload with an unknown op class rejected: %v", err)
	}
	rules := s.apps[0].FsRules
	if v, _ := FsRuleMatch(rules, "/x/f", "read"); v == VerdictDeny {
		t.Error("a rule naming only an unknown class must not match")
	}
	if v, _ := FsRuleMatch(rules, "/y/f", "read"); v != VerdictDeny {
		t.Error("the known class of a mixed rule must still match")
	}
	if err := ValidateFsAccessRules([]FsAccessRule{{Action: ActionDeny, Ops: []string{"future"}}}); err == nil {
		t.Error("ValidateFsAccessRules must reject an unknown class")
	}
	for _, bad := range []string{`""`, `"readwrite"`} {
		raw := []byte(`{"version":1,"applications":[{"id":"a","name":"a","rules":[],"fs_rules":[{"action":"deny","ops":[` + bad + `]}]}]}`)
		if _, err := ParseApplications(raw); err == nil {
			t.Errorf("op %s must still be rejected on parse", bad)
		}
	}
}
