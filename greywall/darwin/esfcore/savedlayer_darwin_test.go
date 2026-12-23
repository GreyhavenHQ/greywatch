package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A kept layer comes back at the next start, for its uid only; bad files
// are skipped.
func TestSavedLayers(t *testing.T) {
	dir := t.TempDir()
	old := layerStoreDir
	layerStoreDir = func() string { return filepath.Join(dir, "layers") }
	t.Cleanup(func() { layerStoreDir = old })

	if err := saveLayer(501, []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := saveLayer(501, []byte(`{"a":2}`)); err != nil { // replaced
		t.Fatal(err)
	}
	if err := saveLayer(502, []byte(`{"b":1}`)); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "layers", "x.json"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "layers", "503.txt"), []byte("{}"), 0o600)
	got := savedLayers()
	if len(got) != 2 || string(got[501]) != `{"a":2}` || string(got[502]) != `{"b":1}` {
		t.Fatalf("%v", got)
	}
	st, err := os.Stat(filepath.Join(dir, "layers"))
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("folder mode %v %v", st.Mode(), err)
	}
	// Not a valid push: nothing applied.
	if n := restoreLayers(); n != 0 {
		t.Fatalf("restored %d", n)
	}
}

// A real push kept at one start is the user's layer at the next, with the
// built-in rule for the layer folder.
func TestRestoreLayer(t *testing.T) {
	dir := t.TempDir()
	old := layerStoreDir
	layerStoreDir = func() string { return dir }
	t.Cleanup(func() { layerStoreDir = old; localLayers.Set(4711, nil) })

	push, err := json.Marshal(profile.Push{
		UID: 4711, Home: "/Users/u", LayerDir: "/Users/u/Library/Group Containers/group.co.greywatch/data",
		HostApp: []engine.MatchRule{{TeamID: "T", SigningID: "co.greywatch.app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := saveLayer(4711, push); err != nil {
		t.Fatal(err)
	}
	localLayers.Set(4711, nil) // a restart: nothing pushed yet
	if n := restoreLayers(); n != 1 {
		t.Fatalf("restored %d", n)
	}
	l := localLayers.Get(4711)
	if l == nil || !l.AllFsEnforcing() {
		t.Fatalf("layer %v: the built-in rule is not in force", l)
	}
	found := false
	for _, p := range l.AllFsBlockPrefixes() {
		if strings.HasPrefix("/Users/u/Library/Group Containers/group.co.greywatch/data/local-layer.json", p) {
			found = true
		}
	}
	if !found {
		t.Fatalf("prefixes %q", l.AllFsBlockPrefixes())
	}
}
