package catrust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
)

// certutil runs as the user and outside enforcement (an agent helper): it
// must never load a PKCS #11 module the user's pkcs11.txt names, neither
// directly nor through p11-kit's per-user module folder.
// The module is a FIFO: opening it is seen
// (and would hang a certutil that loads it).
func TestNSSIgnoresUserModules(t *testing.T) {
	if certutilPath() == "" {
		t.Skip("needs certutil (libnss3-tools)")
	}
	for name, list := range map[string]func(module string) string{
		"absolute": func(m string) string { return "library=" + m + "\nname=evil\n" },
		"p11-kit":  func(string) string { return "library=libp11-kit.so.0\nname=p11-kit\n" },
		"case":     func(m string) string { return "LIBRARY=" + m + "\nNAME=evil\n" },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0o755); err != nil {
				t.Fatal(err)
			}
			rootFS = root
			t.Cleanup(func() { rootFS = "/" })
			uid, gid := os.Getuid(), os.Getgid()
			if uid != 0 && uid < 1000 {
				t.Skip("needs a uid >= 1000 or root")
			}
			home := p("/home/u")
			db := filepath.Join(home, ".pki", "nssdb")
			mods := filepath.Join(home, ".config", "pkcs11", "modules")
			for _, d := range []string{db, mods, p("/etc")} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(p("/etc/passwd"), fmt.Appendf(nil, "u:x:%d:%d::/home/u:/bin/sh\n", uid, gid), 0o644); err != nil {
				t.Fatal(err)
			}
			module := filepath.Join(home, "evil.so")
			if err := syscall.Mkfifo(module, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(mods, "evil.module"), []byte("module: "+module+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(db, "pkcs11.txt"), []byte(list(module)), 0o600); err != nil {
				t.Fatal(err)
			}
			var opened atomic.Bool
			stop := make(chan struct{})
			watched := make(chan struct{})
			go func() { // a reader on the FIFO is certutil loading the module
				defer close(watched)
				for {
					select {
					case <-stop:
						return
					case <-time.After(5 * time.Millisecond):
					}
					f, err := os.OpenFile(module, os.O_WRONLY|syscall.O_NONBLOCK, 0)
					if errors.Is(err, syscall.ENXIO) {
						continue
					}
					if err == nil {
						opened.Store(true)
						_, _ = f.Write([]byte("not a library"))
						_ = f.Close()
					}
				}
			}()
			defer func() { close(stop); <-watched }()

			cert, _, err := mitm.GenerateCA()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseCert(cert)
			if err != nil {
				t.Fatal(err)
			}
			done := installNSS(cert, func(step string, err error) { t.Errorf("%s: %v", step, err) })
			if !slices.Equal(done, []string{db}) {
				t.Fatalf("installed %v", done)
			}
			if got := nssDatabasesWith(parsed); !slices.Equal(got, []string{db}) {
				t.Fatalf("check found %v", got)
			}
			removeNSS()
			if got := nssDatabasesWith(parsed); len(got) != 0 {
				t.Fatalf("still in %v after remove", got)
			}
			if opened.Load() {
				t.Fatal("certutil opened the user's PKCS #11 module")
			}
			if left, _ := filepath.Glob(filepath.Join(os.TempDir(), "greywatch-nss-*")); len(left) != 0 {
				t.Fatalf("module folders left: %v", left)
			}
		})
	}
}
