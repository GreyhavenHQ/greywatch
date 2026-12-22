package seal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k, err := LoadOrCreateFileKey(filepath.Join(t.TempDir(), "k", "local.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := NewKeyring(k)
	id, blob, err := r.Seal([]byte("secret body"), []byte("2026-11-22|http|7"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("secret")) {
		t.Fatal("plaintext in blob")
	}
	got, err := r.Open(id, blob, []byte("2026-11-22|http|7"))
	if err != nil || string(got) != "secret body" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// Moved to another row: fails.
	if _, err := r.Open(id, blob, []byte("2026-11-22|http|8")); err == nil {
		t.Fatal("opened under the wrong aad")
	}
	// Tampered: fails.
	blob[len(blob)-1] ^= 1
	if _, err := r.Open(id, blob, []byte("2026-11-22|http|7")); err == nil {
		t.Fatal("opened a tampered blob")
	}
	if _, err := r.Open("local:nope", blob, nil); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
}

func TestFileKeyIsStableAndPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "local.key")
	k1, err := LoadOrCreateFileKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateFileKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if k1.ID() != k2.ID() {
		t.Fatal("key changed across loads")
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode().Perm())
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateFileKey(p); err == nil {
		t.Fatal("accepted a world-readable key file")
	}
}

func TestKeyringRotation(t *testing.T) {
	dir := t.TempDir()
	old, _ := LoadOrCreateFileKey(filepath.Join(dir, "a"))
	neu, _ := LoadOrCreateFileKey(filepath.Join(dir, "b"))
	r := NewKeyring(old)
	oldID, oldBlob, _ := r.Seal([]byte("before"), nil)
	r.SetActive(neu)
	newID, newBlob, _ := r.Seal([]byte("after"), nil)
	if oldID == newID {
		t.Fatal("rotation kept the key id")
	}
	for id, blob := range map[string][]byte{oldID: oldBlob, newID: newBlob} {
		if _, err := r.Open(id, blob, nil); err != nil {
			t.Fatalf("open %s: %v", id, err)
		}
	}
}
