package api

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func decodeCapture(t *testing.T, b []byte) profile.BodyCapture {
	t.Helper()
	var c profile.BodyCapture
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return c
}

// The body capture settings on a real layer file: an app
// that an existing profile matches, a new bodies: profile, all hosts,
// removal, and the errors.
func TestCaptureSettings(t *testing.T) {
	e := newEnv(t, nil)
	code, body := e.do(t, "GET", "/v1/capture", nil)
	if c := decodeCapture(t, body); code != 200 || c.AllBodies || c.Apps == nil || len(c.Apps) != 0 {
		t.Fatalf("no file: %d %s", code, body)
	}
	layer := `{
  "version": 1,
  "profiles": [
    {"id": "work", "name": "Work tools", "rules": [{"team_id": "TEAMW"}]},
    {"id": "scoped", "rules": [{"team_id": "TEAMS"}], "capture_bodies": true, "body_hosts": ["api.example"]}
  ]
}`
	if err := os.WriteFile(e.layer, []byte(layer), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Write(&store.Batch{Procs: []store.ProcRow{
		{Session: "b:10:1", TS: ms(t0), PID: 10, Path: "/Applications/Work.app/Contents/MacOS/Work", SigningID: "com.work.app", TeamID: "TEAMW"},
		{Session: "b:11:1", TS: ms(t0), PID: 11, Path: "/usr/local/bin/tool"},
		{Session: "b:13:1", TS: ms(t0), PID: 13, Path: "/Applications/S.app/Contents/MacOS/S", SigningID: "com.s", TeamID: "TEAMS"},
	}}); err != nil {
		t.Fatal(err)
	}

	// Work matches the "work" profile: it gets bodies for all its hosts.
	code, body = e.do(t, "POST", "/v1/capture/app", CaptureApp{PID: 10, Session: "b:10:1"})
	c := decodeCapture(t, body)
	if code != 200 || len(c.Apps) != 1 || c.Apps[0].ID != "work" || c.Apps[0].Name != "Work tools" || c.Apps[0].Created ||
		c.App != "work" || e.changed.Load() != 1 {
		t.Fatalf("work: %d %s", code, body)
	}
	// The owner of a process (the drawer switch's state).
	for sess, want := range map[string][2]string{
		"b:10:1": {"work", "all"}, "b:11:1": {"", "default"}, "b:13:1": {"scoped", "hosts"},
	} {
		_, body = e.do(t, "GET", "/v1/capture?session="+sess, nil)
		if c := decodeCapture(t, body); c.Owner == nil || c.Owner.ID != want[0] || c.Owner.Bodies != want[1] {
			t.Fatalf("owner of %s: %s", sess, body)
		}
	}
	// A body_hosts profile is not widened: 409, edit it in Profiles.
	if code, body := e.do(t, "POST", "/v1/capture/app", CaptureApp{PID: 13, Session: "b:13:1"}); code != 409 || !strings.Contains(string(body), "edit_in_profiles") {
		t.Fatalf("scoped: %d %s", code, body)
	}
	// tool matches nothing: a bodies: profile by path.
	code, body = e.do(t, "POST", "/v1/capture/app", CaptureApp{PID: 11, Session: "b:11:1"})
	c = decodeCapture(t, body)
	if code != 200 || len(c.Apps) != 2 || c.Apps[1].ID != "bodies:tool" || c.Apps[1].Path != "/usr/local/bin/tool" || !c.Apps[1].Created ||
		c.App != "bodies:tool" {
		t.Fatalf("tool: %d %s", code, body)
	}

	// All hosts on, work off (its profile stays); tool untouched.
	on := true
	code, body = e.do(t, "PUT", "/v1/capture", profile.BodyCapturePut{AllBodies: &on, Remove: []string{"work"}})
	c = decodeCapture(t, body)
	if code != 200 || !c.AllBodies || len(c.Apps) != 1 || c.Apps[0].ID != "bodies:tool" {
		t.Fatalf("put: %d %s", code, body)
	}
	f, _ := profile.Parse(mustRead(t, e.layer))
	if !f.Default.CaptureAllBodies || len(f.Profiles) != 3 || f.Profiles[0].CaptureBodies {
		t.Fatalf("file after put: %+v", f)
	}
	// Removing the tool removes its profile; all_bodies stays.
	code, body = e.do(t, "PUT", "/v1/capture", profile.BodyCapturePut{Remove: []string{"bodies:tool"}})
	if c := decodeCapture(t, body); code != 200 || !c.AllBodies {
		t.Fatalf("remove: %d %s", code, body)
	}
	if f, _ = profile.Parse(mustRead(t, e.layer)); len(f.Profiles) != 2 {
		t.Fatalf("file after remove: %+v", f)
	}
	// The all-reads switch: the default profile's fs_reads; the
	// user's profiles without reads are named, all_bodies stays.
	pushed := e.changed.Load()
	code, body = e.do(t, "PUT", "/v1/capture", profile.BodyCapturePut{AllReads: &on})
	if c := decodeCapture(t, body); code != 200 || !c.AllReads || !c.AllBodies || strings.Join(c.ReadsOff, ",") != "Work tools,scoped" ||
		e.changed.Load() != pushed+1 {
		t.Fatalf("all reads: %d %s", code, body)
	}
	if f, _ = profile.Parse(mustRead(t, e.layer)); !f.Default.FsReads || !f.Default.CaptureAllBodies {
		t.Fatalf("file after all reads: %+v", f.Default)
	}
	off := false
	if code, body = e.do(t, "PUT", "/v1/capture", profile.BodyCapturePut{AllReads: &off}); code != 200 || decodeCapture(t, body).AllReads {
		t.Fatalf("all reads off: %d %s", code, body)
	}

	// Errors: nothing written, nothing pushed.
	n := e.changed.Load()
	for _, c := range []struct {
		method, path string
		body         any
		code         int
	}{
		{"PUT", "/v1/capture", profile.BodyCapturePut{Remove: []string{"work"}}, 422}, // no body capture now
		{"PUT", "/v1/capture", map[string]any{}, 400},                                 // nothing to change
		{"PUT", "/v1/capture", map[string]any{"remove": []any{}, "bogus": 1}, 400},
		{"POST", "/v1/capture/app", CaptureApp{PID: 99, Session: "b:10:1"}, 409}, // another pid
		{"POST", "/v1/capture/app", CaptureApp{PID: 12, Session: "b:12:1"}, 404},
		{"POST", "/v1/capture/app", CaptureApp{Session: "b:10:1"}, 400},
	} {
		if code, body := e.do(t, c.method, c.path, c.body); code != c.code {
			t.Fatalf("%s %s %v: %d %s", c.method, c.path, c.body, code, body)
		}
	}
	// A file whose keys differ in case: refused, the lock still works
	// after (a panic locked it for good).
	if err := os.WriteFile(e.layer, []byte(`{"version": 1, "Profiles": [{"id": "a", "rules": [{"path": "/usr/local/bin/tool"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := e.do(t, "POST", "/v1/capture/app", CaptureApp{PID: 11, Session: "b:11:1"}); code != 409 {
		t.Fatalf("key case: %d %s", code, body)
	}
	if code, _ := e.do(t, "GET", "/v1/capture", nil); code != 200 {
		t.Fatalf("after key case: %d", code)
	}
	// A blank file: the defaults (a panic).
	if err := os.WriteFile(e.layer, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := e.do(t, "GET", "/v1/capture?session=b:11:1", nil); code != 200 {
		t.Fatalf("blank file: %d %s", code, body)
	}
	// An invalid file is reported, never rewritten.
	if err := os.WriteFile(e.layer, []byte(`{"version": 2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.do(t, "GET", "/v1/capture", nil); code != 409 {
		t.Fatalf("invalid file get: %d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/capture/app", CaptureApp{PID: 10, Session: "b:10:1"}); code != 409 {
		t.Fatalf("invalid file post: %d", code)
	}
	if b := mustRead(t, e.layer); string(b) != `{"version": 2}` || e.changed.Load() != n {
		t.Fatalf("invalid file changed: %s", b)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
