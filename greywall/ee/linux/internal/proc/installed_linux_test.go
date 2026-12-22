package proc

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A process in another mount namespace reports the
// paths of its namespace, so an Installed path counts only when the running
// image is the file at that path here.
func TestHostPath(t *testing.T) {
	dir := t.TempDir()
	installed := filepath.Join(dir, "greywatch-app")
	other := filepath.Join(dir, "elsewhere")
	for _, p := range []string{installed, other} {
		if err := os.WriteFile(p, []byte(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stat := func(p string) unix.Stat_t {
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	r := NewResolver(false)
	r.Installed = map[string]bool{installed: true}
	if got := r.hostPath(installed, stat(installed)); got != installed {
		t.Fatalf("the installed file: %q", got)
	}
	if got := r.hostPath(installed, stat(other)); got != installed+NotInstalledSuffix {
		t.Fatalf("another file at the installed path: %q", got)
	}
	if got := r.hostPath(other, stat(installed)); got != other {
		t.Fatalf("a path not Installed changed: %q", got)
	}

	// HostPath reads the running image of a pid: this test process.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r.Installed = map[string]bool{self: true, installed: true}
	if got := r.HostPath(os.Getpid(), self); got != self {
		t.Fatalf("this process at its own path: %q", got)
	}
	if got := r.HostPath(os.Getpid(), installed); got != installed+NotInstalledSuffix {
		t.Fatalf("this process claiming another path: %q", got)
	}
	if got := r.HostPath(1<<30, installed); got != installed+NotInstalledSuffix {
		t.Fatalf("a gone process: %q", got)
	}
	// Resolve marks it too (the identity the frames and rules use).
	r.Installed = map[string]bool{self: true}
	if id, valid := r.Resolve(os.Getpid()); !valid || id.Path != self {
		t.Fatalf("Resolve of this process: %q valid=%v", id.Path, valid)
	}
	var nilR *Resolver
	if nilR.HostPath(os.Getpid(), installed) != installed {
		t.Fatal("a nil resolver changed the path")
	}
}

// The real case, run by hand: GW_NS_PID is a process in another mount
// namespace whose /usr/bin/greywatch-app is not this namespace's (two
// containers sharing a pid namespace). Skipped otherwise.
func TestHostPathOtherNamespace(t *testing.T) {
	pidStr := os.Getenv("GW_NS_PID")
	if pidStr == "" {
		t.Skip("GW_NS_PID not set")
	}
	var pid int
	for _, c := range pidStr {
		pid = pid*10 + int(c-'0')
	}
	const p = "/usr/bin/greywatch-app"
	r := NewResolver(false)
	r.Installed = map[string]bool{p: true}
	raw, _, err := Exe(pid)
	if err != nil || raw != p {
		t.Fatalf("the other namespace's process reads %q (%v); the test needs %q", raw, err, p)
	}
	id, _ := r.Resolve(pid)
	if id.Path != p+NotInstalledSuffix {
		t.Fatalf("Resolve: %q, want the path marked", id.Path)
	}
	if got := r.HostPath(pid, raw); got != p+NotInstalledSuffix {
		t.Fatalf("HostPath: %q", got)
	}
}
