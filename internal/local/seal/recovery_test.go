package seal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecovery(t *testing.T) {
	priv, pub, _ := GenerateBox()
	path := filepath.Join(t.TempDir(), "recovery.json")
	code := "river pixel quartz robin acid acorn actor adobe agent aisle"
	if err := WriteRecovery(path, priv, code); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	want, _ := NewBoxKey(pub)
	if id, err := RecoveryKeyID(path); err != nil || id != want.ID() {
		t.Fatalf("key id %q %v", id, err)
	}
	got, id, err := ReadRecovery(path, "  RIVER pixel  quartz robin acid acorn actor adobe agent aisle\n")
	if err != nil || !bytes.Equal(got, priv) || id != want.ID() {
		t.Fatalf("read: %v %q", err, id)
	}
	if _, _, err := ReadRecovery(path, "river pixel quartz robin acid acorn actor adobe agent alarm"); !errors.Is(err, ErrRecoveryCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := WriteRecovery(path, priv, "  "); err == nil {
		t.Fatal("empty code accepted")
	}
	// A file that asks for unbounded memory is refused before Argon2 runs.
	raw, _ := os.ReadFile(path)
	_ = os.WriteFile(path, bytes.Replace(raw, []byte(`"m":65536`), []byte(`"m":99999999`), 1), 0o600)
	if _, _, err := ReadRecovery(path, code); err == nil || errors.Is(err, ErrRecoveryCode) {
		t.Fatalf("bad params: %v", err)
	}
}
