package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPackageFileIdentity(t *testing.T) {
	path, err := exec.LookPath("true")
	if err != nil {
		t.Skip("system true executable is unavailable")
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	var image unix.Stat_t
	if err := unix.Stat(path, &image); err != nil {
		t.Fatal(err)
	}
	if image.Uid != 0 || image.Mode&0o022 != 0 {
		t.Skip("system executable is not root controlled")
	}
	if got := packagePath(path, image); got != path {
		t.Fatalf("ordinary system executable rejected: %q", got)
	}
	for _, tc := range []struct {
		name   string
		change func(*unix.Stat_t)
	}{
		{"different inode", func(s *unix.Stat_t) { s.Ino++ }},
		{"different device", func(s *unix.Stat_t) { s.Dev++ }},
		{"user owned", func(s *unix.Stat_t) { s.Uid = 1000 }},
		{"group writable", func(s *unix.Stat_t) { s.Mode |= 0o020 }},
		{"other writable", func(s *unix.Stat_t) { s.Mode |= 0o002 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := image
			tc.change(&changed)
			if got := packagePath(path, changed); got != "" {
				t.Errorf("ineligible package file accepted: %q", got)
			}
		})
	}
	// Cached labels must not bypass the file-identity check.
	c := &pkgCache{byPath: map[string]string{path: "system-package"}}
	if got := c.lookup(path, image); got != "system-package" {
		t.Fatalf("matching cached file: got %q", got)
	}
	image.Ino++
	if got := c.lookup(path, image); got != "" {
		t.Fatalf("cached package survived file mismatch: %q", got)
	}
}

func TestPackageWritableParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("ordinary fixture"), 0o755); err != nil {
		t.Fatal(err)
	}
	var image unix.Stat_t
	if err := unix.Stat(path, &image); err != nil {
		t.Fatal(err)
	}
	if got := packagePath(path, image); got != "" {
		t.Errorf("temporary file assigned a trusted host path: %q", got)
	}
}
