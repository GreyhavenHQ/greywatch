package store

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
)

// An agent started in a folder: changes inside it, in its own state, in
// temp and in tool caches are fine; a change elsewhere, a rename out of the
// folder and a change by a command's child are flags, one per file.
func TestSessionScope(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	// Not under a temp folder (always allowed); the git lookup finds no
	// repository in a folder that does not exist.
	work := "/Users/u/work"
	app := filepath.Join(work, "app")
	claude := proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude", "--add-dir", "../shared")
	claude.Cwd = app
	sh := proc("b:3:1", "b:2:1", t0.Add(time.Second), "/bin/zsh", "zsh", "-c", "source /x/shell-snapshots/snapshot-1 && cd .. && rm x")
	sh.Cwd = app
	rm := proc("b:4:1", "b:3:1", t0.Add(2*time.Second), "/bin/rm", "rm", "x")
	rm.Cwd = work
	mv := fsEv(t0.Add(5*time.Second), "b:2:1", "rename", filepath.Join(app, "a.txt"), false)
	mv.TargetPath = "/Users/u/Desktop/a.txt"
	mustWrite(t, s, &Batch{
		Procs: []ProcRow{claude, sh, rm},
		Fs: []FsRow{
			fsEv(t0.Add(3*time.Second), "b:2:1", "write", filepath.Join(app, "main.go"), false),
			fsEv(t0.Add(3*time.Second), "b:2:1", "write", filepath.Join(work, "shared", "lib.go"), false),
			fsEv(t0.Add(3*time.Second), "b:2:1", "write", "/Users/u/.claude/projects/x.jsonl", false),
			fsEv(t0.Add(3*time.Second), "b:2:1", "write", "/private/tmp/claude-501/out", false),
			fsEv(t0.Add(3*time.Second), "b:2:1", "write", "/Users/u/.cache/go-build/ab", false),
			fsEv(t0.Add(4*time.Second), "b:2:1", "write", "/Users/u/.zshrc", false),
			fsEv(t0.Add(4*time.Second), "b:4:1", "unlink", filepath.Join(work, "x"), false),
			fsEv(t0.Add(6*time.Second), "b:4:1", "unlink", filepath.Join(work, "x"), false),
			mv,
		},
	})
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	q := SessionQuery{ListQuery: ListQuery{From: from, To: to}, Now: ms(t0.Add(time.Minute))}
	rows, _, _, err := s.Sessions(q)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%+v %v", rows, err)
	}
	r := rows[0]
	if r.Folder != app || r.FolderState != FolderChecked || r.Outside != 3 || r.Flags != 3 {
		t.Fatalf("row %+v", r)
	}
	d, err := s.Session("b:2:1", q)
	if err != nil {
		t.Fatal(err)
	}
	wantScope := []agents.ScopeFolder{{Path: app, From: agents.ScopeStart}, {Path: filepath.Join(work, "shared"), From: agents.ScopeArgument}}
	if !reflect.DeepEqual(d.Scope, wantScope) {
		t.Fatalf("scope %+v", d.Scope)
	}
	var got []string
	for _, f := range d.Outside {
		got = append(got, f.Kind+" "+f.Detail+" "+f.Session)
	}
	want := []string{
		"outside_folder " + filepath.Join(work, "x") + " b:4:1",
		"outside_folder /Users/u/Desktop/a.txt b:2:1",
		"outside_folder /Users/u/.zshrc b:2:1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outside\n got %q\nwant %q", got, want)
	}
	if d.Outside[0].TS != ms(t0.Add(6*time.Second)) || d.Outside[0].Name != "rm" {
		t.Fatalf("newest change per file, with the process: %+v", d.Outside[0])
	}
	n := 0
	for _, f := range d.Flags {
		if f.Kind == FlagOutsideFolder {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("flags %+v", d.Flags)
	}
	var cwds []string
	for _, p := range d.Tree {
		cwds = append(cwds, p.Cwd)
	}
	if !reflect.DeepEqual(cwds, []string{app, app, work}) {
		t.Fatalf("tree cwds %q", cwds)
	}
	// The timeline and Home carry the flags too.
	if h, err := s.Home(context.Background(), from, to, nil, ms(t0.Add(time.Minute))); err != nil {
		t.Fatal(err)
	} else {
		var kinds []string
		for _, f := range h.Attention {
			kinds = append(kinds, f.Kind)
		}
		// One per session: the newest file.
		if !reflect.DeepEqual(kinds, []string{FlagOutsideFolder}) || h.Attention[0].Detail != filepath.Join(work, "x") {
			t.Fatalf("home attention %+v", h.Attention)
		}
	}

	tl, err := s.Timeline("b:2:1", TimelineQuery{From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	n = 0
	for _, step := range tl.Steps {
		for _, it := range step.Items {
			if it.Kind == ItemFlag && it.Op == FlagOutsideFolder {
				n++
			}
		}
	}
	if n != 3 {
		t.Fatalf("timeline outside flags: %d", n)
	}

	// The check off: no flags, the folder still shown.
	st := s.Settings()
	st.ScopeCheck = false
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	rows, _, _, _ = s.Sessions(q)
	if r := rows[0]; r.FolderState != FolderOff || r.Outside != 0 || r.Flags != 0 || r.Folder != app {
		t.Fatalf("off: %+v", r)
	}
	// An allowed pattern removes a flag.
	st.ScopeCheck, st.ScopeAllowed = true, append(st.ScopeAllowed, "*/.zshrc")
	if err := s.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	rows, _, _, _ = s.Sessions(q)
	if r := rows[0]; r.Outside != 2 {
		t.Fatalf("allowed: %+v", r)
	}
}

// A session started in a home folder, or with no folder, is not checked.
func TestSessionScopeWideAndUnknown(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	home := proc("b:2:1", "", t0, "/usr/local/bin/claude", "claude")
	home.Cwd = "/home/u"
	none := proc("b:5:1", "", t0, "/usr/local/bin/claude", "claude")
	// A wide folder on the command line voids the check too.
	addHome := proc("b:7:1", "", t0, "/usr/local/bin/claude", "claude", "--add-dir", "/home/u")
	addHome.Cwd = "/home/u/work/app"
	mustWrite(t, s, &Batch{
		Procs: []ProcRow{home, none, addHome},
		Fs: []FsRow{
			fsEv(t0.Add(time.Second), "b:2:1", "write", "/etc/hosts", false),
			fsEv(t0.Add(time.Second), "b:5:1", "write", "/etc/hosts", false),
			fsEv(t0.Add(time.Second), "b:7:1", "write", "/etc/hosts", false),
		},
	})
	rows, _, _, err := s.Sessions(SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}, Now: ms(t0)})
	if err != nil || len(rows) != 3 {
		t.Fatalf("%+v %v", rows, err)
	}
	for _, r := range rows {
		want := map[string]string{"b:2:1": FolderWide, "b:5:1": FolderUnknown, "b:7:1": FolderWide}[r.Session]
		if r.FolderState != want || r.Outside != 0 || r.Flags != 0 {
			t.Errorf("%s: %+v", r.Session, r)
		}
	}
	// The detail's lists are empty, not null (the app's types say arrays).
	d, err := s.Session("b:5:1", SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}, Now: ms(t0)})
	if err != nil || d.Outside == nil || d.Scope == nil || len(d.Scope) != 0 {
		t.Fatalf("unknown folder detail: %+v %v", d, err)
	}
}

// Hundreds of outside-folder flags (one brew install) do
// not push an older deny out of the drawer's flags or Home's attention.
func TestOutsideFlagsDoNotCrowd(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	claude := proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude")
	claude.Cwd = "/Users/u/work/app"
	deny := fsEv(t0.Add(time.Second), "b:2:1", "open", "/etc/hosts", false)
	deny.Result = "deny"
	fs := []FsRow{deny}
	for i := range 250 {
		fs = append(fs, fsEv(t0.Add(time.Minute+time.Duration(i)*time.Millisecond), "b:2:1", "write", fmt.Sprintf("/opt/homebrew/Cellar/x/f%03d", i), false))
	}
	mustWrite(t, s, &Batch{Procs: []ProcRow{claude}, Fs: fs})
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	q := SessionQuery{ListQuery: ListQuery{From: from, To: to}, Now: ms(t0.Add(time.Hour))}
	d, err := s.Session("b:2:1", q)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Flags) != DetailFlagsMax || d.Flags[len(d.Flags)-1].Kind != "fs_deny" || len(d.Outside) != DetailFsMax {
		t.Fatalf("drawer: %d flags, last %+v, %d outside", len(d.Flags), d.Flags[len(d.Flags)-1], len(d.Outside))
	}
	if d.Row.Outside != 250 {
		t.Fatalf("row outside %d", d.Row.Outside)
	}
	h, err := s.Home(context.Background(), from, to, nil, ms(t0.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, f := range h.Attention {
		kinds = append(kinds, f.Kind)
	}
	if !reflect.DeepEqual(kinds, []string{FlagOutsideFolder, "fs_deny"}) {
		t.Fatalf("home attention %v", kinds)
	}
}

// An fs file written before fs_target_ts is read without it
// (no build under the store lock), and the files worker builds it.
func TestTargetIndexBuiltInBackground(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	claude := proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude")
	claude.Cwd = "/Users/u/work/app"
	mv := fsEv(t0.Add(time.Second), "b:2:1", "rename", "/Users/u/work/app/a.txt", false)
	mv.TargetPath = "/Users/u/Desktop/a.txt"
	mustWrite(t, s, &Batch{Procs: []ProcRow{claude}, Fs: []FsRow{mv}})
	f, err := s.acquire(s.DayOf(ms(t0)), KindFs, false)
	if err != nil || f == nil || !f.targetIdx.Load() {
		t.Fatalf("new file without the index: %v", err)
	}
	if _, err := f.db.Exec(`DROP INDEX fs_target_ts`); err != nil {
		t.Fatal(err)
	}
	f.targetIdx.Store(false)
	from, to := ms(t0.Add(-time.Hour)), ms(t0.Add(time.Hour))
	d, err := s.Session("b:2:1", SessionQuery{ListQuery: ListQuery{From: from, To: to}, Now: ms(t0.Add(time.Hour))})
	if err != nil || len(d.Outside) != 1 || d.Outside[0].Detail != "/Users/u/Desktop/a.txt" {
		t.Fatalf("without the index: %+v %v", d, err)
	}
	s.bg.Wait()
	if _, _, ok, err := hasFsIndexes(f.db); err != nil || !ok || !f.targetIdx.Load() {
		t.Fatalf("index not built: %v %v", ok, err)
	}
	s.release(f)
}

// Two processes that change a file in the same millisecond
// give the same blamed process on every load (not map order).
func TestOutsideFlagTieIsStable(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	claude := proc("b:2:1", "", t0, "/Users/u/.local/share/claude/versions/2.1.0", "claude")
	claude.Cwd = "/Users/u/work/app"
	var procs []ProcRow
	var fs []FsRow
	procs = append(procs, claude)
	for i := 3; i < 11; i++ {
		k := fmt.Sprintf("b:%d:1", i)
		procs = append(procs, proc(k, "b:2:1", t0, "/bin/touch", "touch"))
		fs = append(fs, fsEv(t0.Add(time.Second), k, "write", "/etc/x", false))
	}
	mustWrite(t, s, &Batch{Procs: procs, Fs: fs})
	q := SessionQuery{ListQuery: ListQuery{From: ms(t0.Add(-time.Hour)), To: ms(t0.Add(time.Hour))}, Now: ms(t0.Add(time.Hour))}
	for range 20 {
		d, err := s.Session("b:2:1", q)
		if err != nil || len(d.Outside) != 1 || d.Outside[0].Session != "b:10:1" {
			t.Fatalf("%+v %v", d.Outside, err)
		}
	}
}
