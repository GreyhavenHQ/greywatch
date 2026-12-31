package profile

import (
	"errors"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// A user file with a profile that matches Slack (scoped to some hosts, so
// it must be the one that gets bodies: first match wins) and other content
// the edits must keep.
const bodiesFile = `{
  "version": 1,
  "sensitive_paths": ["~/secrets"],
  "profiles": [
    {"id": "slack", "name": "Slack", "rules": [{"team_id": "BQR82RBBHL"}], "monitor_hosts": ["*.slack.com"],
     "capture_bodies": true, "body_hosts": ["files.slack.com"], "fs_reads": true},
    {"id": "tools", "rules": [{"path": "/opt/tools/**"}], "capture_bodies": true}
  ],
  "default_profile": {"exclude_hosts": ["ads.example"]}
}`

func TestBodyCaptureEdits(t *testing.T) {
	c, err := BodyCaptureOf([]byte(bodiesFile))
	if err != nil || c.AllBodies || len(c.Apps) != 1 || c.Apps[0].ID != "tools" || c.Apps[0].Name != "tools" ||
		c.Apps[0].Path != "/opt/tools/**" || c.Apps[0].Created {
		t.Fatalf("initial %+v %v", c, err)
	}

	// Slack's first-match profile keeps bodies for listed hosts: turning
	// it on would widen it to every host, so it is refused,
	// and its owner says so.
	if _, _, err := EnableAppBodies([]byte(bodiesFile), slack, "Slack", false); !errors.Is(err, ErrNotEditable) {
		t.Fatalf("slack with body_hosts: %v", err)
	}
	f := mustParse(t, []byte(bodiesFile))
	if o := f.BodyOwnerFor(slack, false); o.ID != "slack" || o.Bodies != "hosts" {
		t.Fatalf("slack owner %+v", o)
	}
	if o := f.BodyOwnerFor(safari, false); o.ID != "" || o.Bodies != "default" {
		t.Fatalf("safari owner %+v", o)
	}

	// Safari matches nothing: a bodies: profile is added, by signing id,
	// with the default profile's exclusions (an excluded
	// host was then recorded with bodies).
	out, id, err := EnableAppBodies([]byte(bodiesFile), safari, "Safari", false)
	if err != nil || id != "bodies:com.apple.safari" {
		t.Fatalf("enable safari: %q %v", id, err)
	}
	f = mustParse(t, out)
	sp := f.Profiles[2]
	if sp.Rules[0].SigningID != "com.apple.Safari" || sp.Name != "Safari" || len(sp.ExcludeHosts) != 1 || sp.ExcludeHosts[0] != "ads.example" ||
		f.SensitivePaths[0] != "~/secrets" || f.Default.ExcludeHosts[0] != "ads.example" {
		t.Fatalf("after safari: %s", out)
	}
	if strings.Index(string(out), `"sensitive_paths"`) > strings.Index(string(out), `"profiles"`) {
		t.Fatalf("key order: %s", out)
	}
	// The same again: the profile now matches, nothing is added.
	out2, id2, err := EnableAppBodies(out, safari, "Safari", false)
	if err != nil || id2 != id || string(out2) != string(out) {
		t.Fatalf("enable twice: %q %v\n%s", id2, err, out2)
	}
	// A program with only a path gets an escaped path rule.
	out, id, err = EnableAppBodies(out, engine.Identity{Path: "/x/[weird]/Safari"}, "", false)
	if err != nil || id != "bodies:safari" {
		t.Fatalf("path: %q %v", id, err)
	}
	f = mustParse(t, out)
	if r := f.Profiles[3].Rules[0]; r.Path != `/x/\[weird\]/Safari` || !r.Matches(engine.Identity{Path: "/x/[weird]/Safari"}) ||
		r.Matches(engine.Identity{Path: "/x/w/Safari"}) {
		t.Fatalf("path rule %+v", r)
	}

	// PUT changes only what it carries: all hosts on, Safari's profile
	// removed (it holds only what the switch added), tools keeps its
	// profile with capture_bodies off; bodies:safari stays.
	on := true
	out, err = SetBodyCapture(out, BodyCapturePut{AllBodies: &on, Remove: []string{"bodies:com.apple.safari", "tools"}})
	if err != nil {
		t.Fatal(err)
	}
	f = mustParse(t, out)
	if !f.Default.CaptureAllBodies || len(f.Profiles) != 3 || f.Profiles[1].ID != "tools" || f.Profiles[1].CaptureBodies ||
		f.Profiles[2].ID != "bodies:safari" || !f.Profiles[2].CaptureBodies {
		t.Fatalf("after put: %s", out)
	}
	// An app that has no body capture is refused.
	if _, err := SetBodyCapture(out, BodyCapturePut{Remove: []string{"tools"}}); !errors.Is(err, ErrUnknownApp) {
		t.Fatalf("unknown app: %v", err)
	}
	// all_bodies off alone leaves the apps.
	off := false
	out, err = SetBodyCapture(out, BodyCapturePut{AllBodies: &off})
	if err != nil || strings.Contains(string(out), "capture_all_bodies") || !mustParse(t, out).Profiles[2].CaptureBodies {
		t.Fatalf("all off: %v\n%s", err, out)
	}
}

// A bodies: profile the user extended in Profiles only loses its bodies on
// Remove (its fs rules went with it).
func TestBodyCaptureRemoveExtended(t *testing.T) {
	src := []byte(`{"version": 1, "profiles": [{"id": "bodies:x", "rules": [{"path": "/x"}], "capture_bodies": true,
	  "fs_rules": [{"action": "deny", "paths": ["~/.ssh/**"], "ops": ["read"]}], "fs_enforcement_mode": "enforce"}]}`)
	out, err := SetBodyCapture(src, BodyCapturePut{Remove: []string{"bodies:x"}})
	if err != nil {
		t.Fatal(err)
	}
	f := mustParse(t, out)
	if len(f.Profiles) != 1 || f.Profiles[0].CaptureBodies || len(f.Profiles[0].FsRules) != 1 {
		t.Fatalf("extended profile: %s", out)
	}
}

// Keys in another case pass Parse but not this editor (a
// panic locked the edits for good, or an edit did nothing).
func TestBodyCaptureKeyCase(t *testing.T) {
	for _, src := range []string{
		`{"version": 1, "Profiles": [{"id": "a", "rules": [{"path": "/a"}]}]}`,
		`{"version": 1, "profiles": [{"ID": "a", "rules": [{"path": "/a"}], "Capture_Bodies": true}]}`,
		`{"version": 1, "Default_Profile": {"capture_all_bodies": true}}`,
	} {
		if _, _, err := EnableAppBodies([]byte(src), engine.Identity{Path: "/a"}, "", false); !errors.Is(err, ErrNotEditable) {
			t.Errorf("enable %s: %v", src, err)
		}
		on := true
		if _, err := SetBodyCapture([]byte(src), BodyCapturePut{AllBodies: &on}); !errors.Is(err, ErrNotEditable) {
			t.Errorf("put %s: %v", src, err)
		}
	}
}

// A profile that may own the program through its script rule (the stored
// identity has none) makes the switch stop (it edited
// another profile and showed ON while nothing changed).
func TestBodyCaptureScriptRule(t *testing.T) {
	src := []byte(`{"version": 1, "profiles": [{"id": "gemini", "rules": [{"signing_id": "node", "script_glob": "**/gemini-cli/**"}]}]}`)
	node := engine.Identity{SigningID: "node", Path: "/opt/homebrew/bin/node"}
	if _, _, err := EnableAppBodies(src, node, "node", false); !errors.Is(err, ErrNotEditable) {
		t.Fatalf("script rule: %v", err)
	}
	if o := mustParse(t, src).BodyOwnerFor(node, false); o.Ambiguous != "gemini" {
		t.Fatalf("owner %+v", o)
	}
}

// No file: the defaults; turning bodies on creates a minimal file.
func TestBodyCaptureNoFile(t *testing.T) {
	c, err := BodyCaptureOf(nil)
	if err != nil || c.AllBodies || c.Apps == nil || len(c.Apps) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	on := true
	out, err := SetBodyCapture(nil, BodyCapturePut{AllBodies: &on})
	if err != nil || !mustParse(t, out).Default.CaptureAllBodies {
		t.Fatalf("%v %s", err, out)
	}
	out, id, err := EnableAppBodies(nil, engine.Identity{TeamID: "TEAM1", Path: "/a/b"}, "b", false)
	if err != nil || id != "bodies:team1" || mustParse(t, out).Profiles[0].Rules[0] != (engine.MatchRule{TeamID: "TEAM1"}) {
		t.Fatalf("%q %v %s", id, err, out)
	}
	if _, _, err := EnableAppBodies(nil, engine.Identity{}, "", false); err == nil {
		t.Fatal("empty identity accepted")
	}
}

// An invalid file is never rewritten.
func TestBodyCaptureInvalidFile(t *testing.T) {
	bad := []byte(`{"version": 1, "profiles": [{"id": "x", "rules": []}]}`)
	on := true
	if _, err := SetBodyCapture(bad, BodyCapturePut{AllBodies: &on}); err == nil {
		t.Fatal("invalid file edited")
	}
	if _, _, err := EnableAppBodies(bad, safari, "", false); err == nil {
		t.Fatal("invalid file edited")
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"com.tinyspeck.slackmacgap": "com.tinyspeck.slackmacgap",
		"My App (x86)":              "my-app-x86",
		"":                          "app",
		"///":                       "app",
		strings.Repeat("a", 100):    strings.Repeat("a", 64),
	} {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func mustParse(t *testing.T, b []byte) *File {
	t.Helper()
	f, err := Parse(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return f
}

// The all-reads switch sets the default profile's fs_reads and keeps every
// other key; a bodies: profile the switch added follows it, one the user
// extended and the user's own profiles keep their setting (reads_off).
func TestAllReadsSwitch(t *testing.T) {
	src := []byte(`{"version": 1, "all_programs": {"fs_presets": ["secrets"]},
	  "default_profile": {"exclude_hosts": ["x.example"]},
	  "profiles": [
	    {"id": "term", "name": "Terminal", "rules": [{"path": "/bin/zsh"}]},
	    {"id": "agent", "rules": [{"path": "/a"}], "fs_reads": true},
	    {"id": "bodies:s", "name": "S", "rules": [{"path": "/s"}], "capture_bodies": true},
	    {"id": "bodies:x", "rules": [{"path": "/x"}], "capture_bodies": true, "body_hosts": ["h"]}]}`)
	c, err := BodyCaptureOf(src)
	if err != nil || c.AllReads || strings.Join(c.ReadsOff, ",") != "Terminal,bodies:x" {
		t.Fatalf("before: %+v %v", c, err)
	}
	on, off := true, false
	out, err := SetBodyCapture(src, BodyCapturePut{AllReads: &on})
	if err != nil {
		t.Fatal(err)
	}
	f := mustParse(t, out)
	if !f.Default.FsReads || len(f.Default.ExcludeHosts) != 1 || len(f.AllPrograms.FsPresets) != 1 || f.Default.CaptureAllBodies {
		t.Fatalf("default after on: %s", out)
	}
	if f.Profiles[0].FsReads || !f.Profiles[1].FsReads || !f.Profiles[2].FsReads || f.Profiles[3].FsReads {
		t.Fatalf("profiles after on: %s", out)
	}
	if c, _ := BodyCaptureOf(out); !c.AllReads || strings.Join(c.ReadsOff, ",") != "Terminal,bodies:x" {
		t.Fatalf("state after on: %+v", c)
	}
	out, err = SetBodyCapture(out, BodyCapturePut{AllReads: &off})
	if err != nil {
		t.Fatal(err)
	}
	f = mustParse(t, out)
	if f.Default.FsReads || !f.Profiles[1].FsReads || f.Profiles[2].FsReads {
		t.Fatalf("after off: %s", out)
	}
	// No file: the switch writes the default profile only.
	out, err = SetBodyCapture(nil, BodyCapturePut{AllReads: &on})
	if err != nil || !mustParse(t, out).Default.FsReads {
		t.Fatalf("no file: %v %s", err, out)
	}
	// default_profile.disabled is reported: the switch has no effect.
	if c, _ := BodyCaptureOf([]byte(`{"version": 1, "default_profile": {"disabled": true}}`)); !c.DefaultDisabled {
		t.Fatalf("disabled: %+v", c)
	}
}

func TestMaxBodyBytes(t *testing.T) {
	for in, want := range map[string]int{
		`{"version":1}`:                           DefaultMaxBodyBytes,
		`{"version":1,"max_body_bytes":1048576}`:  1 << 20,
		`{"version":1,"max_body_bytes":2097152}`:  LimitMaxBodyBytes,
		`{"version":1,"max_body_bytes":2097153}`:  0,
		`{"version":1,"max_body_bytes":262143}`:   0,
		`{"version":1,"max_body_bytes":-1}`:       0,
		`{"version":1,"max_body_bytes":"262144"}`: 0,
	} {
		f, err := Parse([]byte(in))
		if want == 0 {
			if err == nil {
				t.Errorf("%s: accepted", in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		l, err := Compile(f, Options{Home: "/h"})
		if err != nil || l.MaxBodyBytes() != want {
			t.Errorf("%s: layer has %d (%v), want %d", in, l.MaxBodyBytes(), err, want)
		}
	}
	if n := (*Layer)(nil).MaxBodyBytes(); n != DefaultMaxBodyBytes {
		t.Errorf("nil layer: %d", n)
	}
}

func TestSetMaxBodyBytes(t *testing.T) {
	size := func(n int) BodyCapturePut { return BodyCapturePut{MaxBodyBytes: &n} }
	base := []byte(`{"version":1,"sensitive_paths":["~/secrets"]}`)
	big, err := SetBodyCapture(base, size(2<<20))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := BodyCaptureOf(big); err != nil || c.MaxBodyBytes != 2<<20 {
		t.Fatalf("after the edit: %+v, %v", c, err)
	}
	if !strings.Contains(string(big), "~/secrets") {
		t.Errorf("the edit lost a key: %s", big)
	}
	// The default is not written.
	back, err := SetBodyCapture(big, size(DefaultMaxBodyBytes))
	if err != nil || strings.Contains(string(back), "max_body_bytes") {
		t.Errorf("back to the default: %s, %v", back, err)
	}
	if _, err := SetBodyCapture(base, size(3<<20)); err == nil {
		t.Error("3 MiB accepted")
	}
	// A smaller limit records less: it does not ride on a grace, unless the
	// grace's confirmation started from it.
	if !CaptureKeeps(big, back, nil) || CaptureKeeps(back, big, nil) || !CaptureKeeps(back, big, [][]byte{base}) {
		t.Error("CaptureKeeps: a larger limit keeps, a smaller one does not")
	}
}
