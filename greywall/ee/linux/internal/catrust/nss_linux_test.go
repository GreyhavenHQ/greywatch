package catrust

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
)

func TestNSSDirectoryCreationUsesUserCredentials(t *testing.T) {
	if os.Geteuid() != 0 || certutilPath() == "" {
		t.Skip("requires root and certutil in an isolated Linux test environment")
	}
	root, err := os.MkdirTemp("", "greywatch-nss-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	rootFS = root
	defer func() { rootFS = "/" }()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	home := p("/home/test-user")
	victim := p("/root-owned-fixture")
	for _, dir := range []string{home, victim, p("/etc")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(home, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p("/etc/passwd"), []byte("test-user:x:1000:1000::/home/test-user:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, _, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	pki := filepath.Join(home, ".pki")
	if err := os.Symlink(victim, pki); err != nil {
		t.Fatal(err)
	}
	installNSS(cert, func(string, error) {})
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if info.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("symlink target changed ownership")
	}
	if _, err := os.Stat(filepath.Join(victim, "nssdb")); !os.IsNotExist(err) {
		t.Fatal("created files under root-owned symlink target")
	}
	if err := os.Remove(pki); err != nil {
		t.Fatal(err)
	}
	done := installNSS(cert, func(step string, err error) { t.Errorf("%s: %v", step, err) })
	if len(done) != 1 {
		t.Fatalf("normal user database not installed: %v", done)
	}
	info, err = os.Stat(filepath.Join(pki, "nssdb"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Sys().(*syscall.Stat_t).Uid != 1000 {
		t.Fatal("normal database must be user-owned")
	}
}
