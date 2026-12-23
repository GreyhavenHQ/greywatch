package mitm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBypassMatching(t *testing.T) {
	b := NewBypassList([]string{"bank.com", " Pinned.Example ", ""})

	cases := map[string]bool{
		"bank.com":           true,
		"api.bank.com":       true,
		"BANK.com":           true, // case-insensitive
		"notbank.com":        false,
		"bank.com.evil.com":  false,
		"pinned.example":     true,
		"sub.pinned.example": true,
		"example":            false,
		"":                   false,
	}
	for host, want := range cases {
		if got := b.Matches(host); got != want {
			t.Errorf("Matches(%q) = %v, want %v", host, got, want)
		}
	}

	var nilList *BypassList
	if nilList.Matches("bank.com") {
		t.Error("nil BypassList should match nothing")
	}
}

func TestLoadBypass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, BypassFile)
	if err := os.WriteFile(path, []byte("# comment\nbank.com\n\n  pinned.example  \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := LoadBypass(path)
	if !b.Matches("api.bank.com") || !b.Matches("pinned.example") {
		t.Fatal("loaded bypass did not match expected hosts")
	}
	if b.Matches("other.com") {
		t.Fatal("matched a host not in the file")
	}

	// Missing file → empty list, matches nothing.
	if LoadBypass(filepath.Join(dir, "nope.txt")).Matches("bank.com") {
		t.Fatal("missing file should yield an empty list")
	}
}
