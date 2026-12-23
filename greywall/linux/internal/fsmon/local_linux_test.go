package fsmon

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// TestLocalCaptureSubscriptions (real kernel): a local profile
// tracks the process and gets its changes, tagged for its uid; read-only opens are not even subscribed until a profile reports
// reads, and then they are. Same setup as TestCaptureEndToEnd.
func TestLocalCaptureSubscriptions(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("privileged test; set GREYWATCH_PRIV_TESTS=1 and run as root")
	}
	root := os.Getenv("GREYWATCH_FS_TEST_ROOT")
	if root == "" {
		t.Skip("set GREYWATCH_FS_TEST_ROOT to a tmpfs mount")
	}
	dir, err := os.MkdirTemp(root, "gwlocal")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "cat"} {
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
	compile := func(reads bool) *profile.Layer {
		f, err := profile.Parse([]byte(fmt.Sprintf(`{"version":1,"default_profile":{"disabled":true},
			"profiles":[{"id":"t","rules":[{"path":%q}],"monitor_paths":[%q],"fs_reads":%v}]}`, bin+"/*", dir, reads)))
		if err != nil {
			t.Fatal(err)
		}
		l, err := profile.Compile(f, profile.Options{Home: "/root"})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	var layer atomic.Pointer[profile.Layer]
	layer.Store(compile(false))
	me := uint32(os.Getuid())

	sink := &recSink{}
	m := New(sink, proc.NewResolver(false))
	m.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == me {
			return layer.Load()
		}
		return nil
	}, func() bool { return layer.Load().WantsReads() })
	if err := m.Start(Options{Roots: []string{"/", root}}); err != nil {
		t.Fatalf("start: %v (%+v)", err, m.Status())
	}
	defer m.Stop()
	time.Sleep(300 * time.Millisecond)

	file := filepath.Join(dir, "a.txt")
	run := func() {
		script := fmt.Sprintf("echo hi > %s; %s/cat %s >/dev/null", file, bin, file)
		if out, err := exec.Command(filepath.Join(bin, "sh"), "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("child: %v: %s", err, out)
		}
	}
	collect := func(want ...string) map[string]bool {
		ops := map[string]bool{}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			for _, f := range sink.drain() {
				if f.Payload.Path != file {
					continue
				}
				if f.Local == nil || f.Local.Profile != "t" || f.Local.UID != me {
					t.Fatalf("frame %+v local %+v", f, f.Local)
				}
				ops[f.Payload.Op] = true
			}
			done := true
			for _, w := range want {
				done = done && ops[w]
			}
			if done {
				time.Sleep(300 * time.Millisecond) // catch a late unwanted op
				for _, f := range sink.drain() {
					if f.Payload.Path == file {
						ops[f.Payload.Op] = true
					}
				}
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		return ops
	}

	run()
	ops := collect("create", "write")
	if !ops["create"] || !ops["write"] || ops["open"] {
		t.Fatalf("reads off: ops %v; stats %s", ops, m.StatsJSON())
	}

	layer.Store(compile(true))
	m.UpdateSubscriptions()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	run()
	if ops := collect("open"); !ops["open"] {
		t.Fatalf("reads on: ops %v; stats %s", ops, m.StatsJSON())
	}
}

// localMask: a tracked process loses OPEN unless its user's layer reports
// reads; a record of a process that is not tracked is not changed.
func TestLocalMask(t *testing.T) {
	m, _ := localMon(t, "")
	m.OnExec(100, vimID, 1, testUID)
	all := uint64(unix.FAN_OPEN | unix.FAN_CLOSE_WRITE)
	if got := m.localMask(100, all); got != unix.FAN_CLOSE_WRITE {
		t.Fatalf("reads off: %#x", got)
	}
	if got := m.localMask(100, unix.FAN_OPEN|unix.FAN_ONDIR); got&^unix.FAN_ONDIR != 0 {
		t.Fatalf("open only: %#x", got)
	}
	if got := m.localMask(999, all); got != all {
		t.Fatalf("not tracked: %#x", got)
	}
	r, _ := localMon(t, `{"version":1,"default_profile":{"fs_reads":true}}`)
	r.OnExec(100, vimID, 1, testUID)
	if got := r.localMask(100, all); got != all {
		t.Fatalf("reads on: %#x", got)
	}
}

// trackedCurrent reads /proc once per TTL for a live entry; a copy with
// another start time (a fork) and a tombstoned entry are checked again.
func TestTrackedCurrentCache(t *testing.T) {
	m := New(&recSink{}, nil)
	me := int32(os.Getpid())
	info, err := proc.StatIdentity(int(me))
	if err != nil {
		t.Skip(err)
	}
	m.tree[me] = procInfo{start: info.StartTime}
	if !m.trackedCurrent(me) || m.tree[me].checkedStart != info.StartTime {
		t.Fatalf("first check: %+v", m.tree[me])
	}
	// Cached: a wrong start written behind the cache's back is not seen...
	p := m.tree[me]
	p.checkedStart = p.start
	m.tree[me] = p
	if !m.trackedCurrent(me) {
		t.Fatal("cached check failed")
	}
	// ...but an entry whose start differs from the checked one is re-read.
	p.start = info.StartTime + 1
	m.tree[me] = p
	if m.trackedCurrent(me) {
		t.Fatal("copied entry with another start passed")
	}
	if _, ok := m.tree[me]; ok {
		t.Fatal("stale entry kept")
	}
	// A tombstoned entry is always re-read.
	m.tree[me] = procInfo{start: info.StartTime, checkedStart: info.StartTime, checkedAt: nowMillis(), exitedAt: nowMillis()}
	if !m.trackedCurrent(me) {
		t.Fatal("tombstone of a live process")
	}
	// Expired: re-read.
	m.tree[me] = procInfo{start: info.StartTime + 1, checkedStart: info.StartTime + 1, checkedAt: nowMillis() - trackCheckTTL - 1}
	if m.trackedCurrent(me) {
		t.Fatal("expired cache passed a wrong start")
	}
}
