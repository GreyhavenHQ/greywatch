package fsmon

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// TestCaptureEndToEnd needs root + CAP_SYS_ADMIN and a marked-able filesystem
// (tmpfs works; docker's overlay root may not support FID). Set
// GREYWATCH_PRIV_TESTS=1 and GREYWATCH_FS_TEST_ROOT to a tmpfs mount.
func TestCaptureEndToEnd(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("privileged test; set GREYWATCH_PRIV_TESTS=1 and run as root")
	}
	root := os.Getenv("GREYWATCH_FS_TEST_ROOT")
	if root == "" {
		t.Skip("set GREYWATCH_FS_TEST_ROOT to a tmpfs mount")
	}
	dir, err := os.MkdirTemp(root, "gwfs")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	sink := &recSink{}
	m := New(sink, proc.NewResolver(false))
	// Track every process; scope by path to our temp dir only.
	lf, err := profile.Parse([]byte(fmt.Sprintf(`{"version":1,"default_profile":{"disabled":true},
		"profiles":[{"id":"any","name":"Any","rules":[{"path":"/**"}],"monitor_paths":[%q],"fs_reads":true}]}`, dir)))
	if err != nil {
		t.Fatal(err)
	}
	layer, err := profile.Compile(lf, profile.Options{Home: "/root"})
	if err != nil {
		t.Fatal(err)
	}
	m.SetLocalLayers(func(uint32) *profile.Layer { return layer }, layer.WantsReads)
	if err := m.Start(Options{Roots: []string{"/", root}}); err != nil {
		t.Fatalf("start: %v (%+v)", err, m.Status())
	}
	defer m.Stop()
	if m.rt.bpf == nil {
		t.Fatalf("expected eBPF process source: %+v", m.Status())
	}
	time.Sleep(300 * time.Millisecond) // let seeding + subscriptions settle

	// Exec attribution rides FAN_OPEN_EXEC on a MARKED filesystem; the test
	// marks only the tmpfs (docker's overlay root can't be marked), so run
	// copies of the tools from there.
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	for _, tool := range []string{"sh", "cat", "mv", "rm"} {
		src, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(err)
		}
		if p, err := filepath.EvalSymlinks(src); err == nil {
			src = p
		}
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, tool), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "a.txt")
	script := fmt.Sprintf("echo hi > %s; %s/cat %s >/dev/null; %s/mv %s %s.moved; %s/rm %s.moved", file, bin, file, bin, file, file, bin, file)
	cmd := exec.Command(filepath.Join(bin, "sh"), "-c", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}

	deadline := time.Now().Add(5 * time.Second)
	ops := map[string]bool{}
	for time.Now().Before(deadline) {
		for _, f := range sink.drain() {
			if filepath.Dir(f.Payload.Path) == dir && f.Local != nil && f.Local.Profile == "any" && f.SessionID != "" {
				ops[f.Payload.Op] = true
			}
		}
		if ops["create"] && ops["write"] && ops["open"] && ops["rename"] && ops["unlink"] {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, want := range []string{"create", "write", "open", "rename", "unlink"} {
		if !ops[want] {
			t.Errorf("missing op %q; got %v; stats %s", want, ops, m.StatsJSON())
		}
	}
}
