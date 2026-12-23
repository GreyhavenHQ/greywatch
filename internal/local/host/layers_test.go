package host

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

func TestLayers(t *testing.T) {
	base := t.TempDir()
	var errs []error
	ls := &Layers{
		BaseDir: base, InScope: HumanUsers(1000, 60000),
		Home:    func(uid uint32) (string, error) { return "/home/u", nil },
		OnError: func(_ uint32, err error) { errs = append(errs, err) },
	}
	changes := 0
	ls.SetOnChange(func() {
		changes++
		_ = ls.AnyWantsReads() // the callback runs outside the lock
	})
	if ls.Get(0) != nil {
		t.Fatal("root got a layer")
	}
	l := ls.Get(1000)
	if changes != 1 || ls.AnyWantsReads() {
		t.Fatalf("first compile: %d changes, reads %v", changes, ls.AnyWantsReads())
	}
	if l == nil || ls.Get(1000) != l {
		t.Fatal("default layer not cached")
	}
	editor := engine.Identity{SigningID: "com.example.editor", Path: "/usr/bin/editor"}
	if !l.Tracks(editor) {
		t.Fatal("default profile does not track every process")
	}
	if !l.Flow(editor, "api.anthropic.com").CaptureBodies {
		t.Fatal("default profile: AI host bodies")
	}

	// A user file: profile "x" turns file reads on for one app.
	dir := filepath.Join(base, "1000")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := `{"version":1,"profiles":[{"id":"x","rules":[{"path":"/usr/bin/editor"}],"fs_reads":true}]}`
	if err := os.WriteFile(ls.LayerPath(1000), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	ls.Reload(1000)
	l2 := ls.Get(1000)
	if l2 == l || l2.ProfileID(editor) != "x" || !l2.WantsReads() {
		t.Fatalf("reloaded layer: profile %q", l2.ProfileID(editor))
	}
	if changes != 2 || !ls.AnyWantsReads() {
		t.Fatalf("reload: %d changes, reads %v", changes, ls.AnyWantsReads())
	}

	// A bad file keeps the last good layer and reports.
	if err := os.WriteFile(ls.LayerPath(1000), []byte(`{"version":9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ls.Reload(1000)
	if ls.Get(1000) != l2 || len(errs) == 0 {
		t.Fatalf("bad file: layer changed or no error (%v)", errs)
	}

	// No home: still a layer (default profile), with an error.
	errs = nil
	ls2 := &Layers{
		BaseDir: base, Home: func(uint32) (string, error) { return "", errors.New("no such user") },
		OnError: func(_ uint32, err error) { errs = append(errs, err) },
	}
	if ls2.Get(1001) == nil || len(errs) == 0 {
		t.Fatal("no home: want the default layer and an error")
	}
}
