package catrust

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
)

func TestReconcileRetriesOnlyFailedTrustStep(t *testing.T) {
	root := fakeRoot(t)
	cert, _, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Install(cert); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, FirefoxPolicy), []byte(`{"policies":{"Certificates":[]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	updates := 0
	old := runCmd
	runCmd = func(args ...string) error { updates++; return old(args...) }
	for range 2 {
		st, err := Reconcile(cert)
		if err == nil || st.Error == "" || !st.Installed || st.Firefox {
			t.Fatalf("status %+v err=%v", st, err)
		}
	}
	if updates != 0 {
		t.Fatalf("repeated system update %d times", updates)
	}
}

func TestDistroRequiresUpdateTool(t *testing.T) {
	fakeRoot(t)
	findTool = func(string) (string, error) { return "", errors.New("missing") }
	if _, ok := detectDistro(); ok {
		t.Fatal("accepted unavailable tool")
	}
}

func TestUserCommandEnvironment(t *testing.T) {
	t.Setenv("GREYWATCH_TEST_PRIVATE_VALUE", "should-not-inherit")
	out, err := outputAs(os.Getuid(), os.Getgid(), "/test-home", "/usr/bin/env")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "GREYWATCH_TEST_PRIVATE_VALUE") || !strings.Contains(string(out), "HOME=/test-home") {
		t.Fatalf("unexpected environment %q", out)
	}
}
