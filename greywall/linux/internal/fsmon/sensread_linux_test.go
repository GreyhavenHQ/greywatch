//go:build linux && (386 || amd64 || arm64)

package fsmon

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

func sensEvent(watch, below uint32, names ...string) *sensreadSensEvent {
	ev := &sensreadSensEvent{Watch: watch, Below: below}
	for i, n := range names {
		for j := 0; j < len(n); j++ {
			ev.Names[i][j] = int8(n[j])
		}
	}
	return ev
}

// The path is the entry's, then the names from the entry down (the kernel
// sends them file first); a bad name or entry is refused.
func TestSensPathOf(t *testing.T) {
	r := &sensReader{paths: []string{"/home/dev/.ssh", "/home/dev/.netrc"}}
	cases := []struct {
		ev   *sensreadSensEvent
		want string
		ok   bool
	}{
		{sensEvent(0, 2, "id", "sub"), "/home/dev/.ssh/sub/id", true},
		{sensEvent(0, 1, "id_rsa"), "/home/dev/.ssh/id_rsa", true},
		{sensEvent(1, 0), "/home/dev/.netrc", true},
		{sensEvent(2, 0), "", false},
		{sensEvent(0, 1, ".."), "", false},
		{sensEvent(0, 1, ""), "", false},
		{sensEvent(0, 9), "", false},
	}
	for _, c := range cases {
		got, ok := r.pathOf(c.ev)
		if got != c.want || ok != c.ok {
			t.Errorf("%+v: %q %v", c.ev.Names[:2], got, ok)
		}
	}
}

// A create or rename at a selected or missing path, or above one, asks for
// a new selection; one below or beside does not.
func TestSensWants(t *testing.T) {
	r := &sensReader{}
	w := []string{"/home/dev/.aws", "/home/dev/.ssh"}
	r.want.Store(&w)
	for p, want := range map[string]bool{
		"/home/dev": true, "/home/dev/.aws": true, "/home": true,
		"/home/dev/.awsx": false, "/home/dev/.ssh/id": false, "": false,
	} {
		if got := r.wants(p); got != want {
			t.Errorf("wants(%q) = %v", p, got)
		}
	}
}

// The source's events take the fanotify path with their access.
func TestSensReadEmit(t *testing.T) {
	m, sink := localMon(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"shadow","fs_presets":["secrets"]}}`)
	m.OnExec(200, vimID, 1, testUID)
	m.emitFanOps(maskSensReadWrite, 200, testHome+"/.aws/credentials", "", 1000)
	frames := sink.drain()
	if len(frames) != 1 || frames[0].Payload.Access != "readwrite" || frames[0].Payload.Op != "open" ||
		frames[0].Local == nil || !frames[0].Local.Sensitive {
		t.Fatalf("frames %+v", frames)
	}
}

// The program on the real kernel: a read under a selected folder is
// reported with its names, mode and inode; a write-only open, a read
// elsewhere, the daemon's own read and a match deeper than MAX_BELOW are
// not. Run once with fexit and once with the kprobe fallback.
func TestSensReadBPF(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires root and kernel BTF")
	}
	for _, kprobe := range []bool{false, true} {
		t.Run("kprobe="+strconv.FormatBool(kprobe), func(t *testing.T) {
			sensForceKprobe = kprobe
			defer func() { sensForceKprobe = false }()
			testSensReadBPF(t, kprobe)
		})
	}
}

func testSensReadBPF(t *testing.T, kprobe bool) {
	r, err := openSensReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if kprobe && r.kind != "kprobe" {
		t.Fatalf("kind %q", r.kind)
	}
	t.Logf("attached with %s", r.kind)
	dir := t.TempDir()
	sec := filepath.Join(dir, "sec")
	deep := filepath.Join(sec, "1", "2", "3", "4", "5", "6", "7", "8", "9")
	for _, d := range []string{filepath.Join(sec, "a", "b"), filepath.Join(dir, "other"), deep} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"key": filepath.Join(sec, "a", "b", "key"), "other": filepath.Join(dir, "other", "f"),
		"w": filepath.Join(sec, "w"), "deep": filepath.Join(deep, "f"), "rw": filepath.Join(sec, "rw"),
	}
	for _, p := range files {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(sec, &st); err != nil {
		t.Fatal(err)
	}
	r.paths, r.ids = []string{sec}, map[string]uint32{sec: 0}
	if err := r.maps.Watch.Put(st.Ino, uint32(0)); err != nil {
		t.Fatal(err)
	}
	if err := r.maps.Uids.Put(uint32(os.Geteuid()), uint8(1)); err != nil { //nolint:gosec // uid fits
		t.Fatal(err)
	}
	run := func(name string, args ...string) {
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	// The test's own read (the daemon's pid) is not reported.
	if _, err := os.ReadFile(files["key"]); err != nil {
		t.Fatal(err)
	}
	run("cat", files["other"])
	run("sh", "-c", "echo y > "+files["w"])
	run("cat", files["deep"])
	run("cat", files["key"])
	run("sh", "-c", "exec 3<>"+files["rw"])

	var got []sensreadSensEvent
	deadline := time.Now().Add(3 * time.Second)
	r.reader.SetDeadline(deadline)
	for len(got) < 2 && time.Now().Before(deadline) {
		rec, err := r.reader.Read()
		if err != nil {
			break
		}
		var ev sensreadSensEvent
		if err := decodeSens(rec.RawSample, &ev); err != nil {
			t.Fatal(err)
		}
		got = append(got, ev)
	}
	if len(got) != 2 {
		t.Fatalf("events %d, want 2 (cat key, sh rw)", len(got))
	}
	p, ok := r.pathOf(&got[0])
	if !ok || p != files["key"] || got[0].Mode&fmodeWrite != 0 || got[0].Below != 3 {
		t.Fatalf("read: %q %v %+v", p, ok, got[0])
	}
	var kst unix.Stat_t
	if err := unix.Stat(files["key"], &kst); err != nil || kst.Ino != got[0].Ino {
		t.Fatalf("inode %d, want %d", got[0].Ino, kst.Ino)
	}
	if p, ok := r.pathOf(&got[1]); !ok || p != files["rw"] || got[1].Mode&fmodeWrite == 0 {
		t.Fatalf("readwrite: %q %v %+v", p, ok, got[1])
	}
	var c uint64
	if err := r.maps.Counts.Lookup(uint32(1), &c); err != nil || c != 1 {
		t.Fatalf("deep count %d %v", c, err)
	}
}

// An open refused by an LSM is not a read: a BPF LSM file_open hook (as BPF
// LSM enforcement, AppArmor or SELinux) refuses cat's open of one selected
// file; only the read of the other file is reported. With fexit and with
// the kprobe fallback (the hook runs inside security_file_open, after an
// fentry or a plain kprobe).
func TestSensReadSkipsLSMRefusal(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires root and kernel BTF")
	}
	lsms, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil || !slices.Contains(strings.Split(strings.TrimSpace(string(lsms)), ","), "bpf") {
		t.Skipf("BPF LSM not active (%q, %v)", lsms, err)
	}
	var deny testdenyObjects
	if err := loadTestdenyObjects(&deny, nil); err != nil {
		t.Fatal(err)
	}
	defer deny.Close()
	l, err := link.AttachLSM(link.LSMOptions{Program: deny.GreywatchTestDeny})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, kprobe := range []bool{false, true} {
		t.Run("kprobe="+strconv.FormatBool(kprobe), func(t *testing.T) {
			sensForceKprobe = kprobe
			defer func() { sensForceKprobe = false }()
			testSensReadSkipsLSMRefusal(t, &deny, kprobe)
		})
	}
}

func testSensReadSkipsLSMRefusal(t *testing.T, deny *testdenyObjects, kprobe bool) {
	r, err := openSensReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if want := map[bool]string{false: "fexit", true: "kprobe"}[kprobe]; r.kind != want {
		t.Fatalf("kind %q, want %q", r.kind, want)
	}
	sec := filepath.Join(t.TempDir(), "sec")
	if err := os.MkdirAll(sec, 0o700); err != nil {
		t.Fatal(err)
	}
	refused, allowed := filepath.Join(sec, "refused"), filepath.Join(sec, "allowed")
	for _, p := range []string{refused, allowed} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var st, rst unix.Stat_t
	if err := unix.Stat(sec, &st); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(refused, &rst); err != nil {
		t.Fatal(err)
	}
	r.paths, r.ids = []string{sec}, map[string]uint32{sec: 0}
	if err := r.maps.Watch.Put(st.Ino, uint32(0)); err != nil {
		t.Fatal(err)
	}
	if err := r.maps.Uids.Put(uint32(os.Geteuid()), uint8(1)); err != nil { //nolint:gosec // uid fits
		t.Fatal(err)
	}
	if err := deny.Deny.Put(rst.Ino, uint8(1)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deny.Deny.Delete(rst.Ino) }()

	refusedCat := exec.Command("cat", refused)
	out, err := refusedCat.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not permitted") {
		t.Fatalf("cat of the refused file: %v %s", err, out)
	}
	allowedCat := exec.Command("cat", allowed)
	if out, err := allowedCat.CombinedOutput(); err != nil {
		t.Fatalf("cat %s: %v %s", allowed, err, out)
	}
	var got []string
	r.reader.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	for {
		rec, err := r.reader.Read()
		if err != nil {
			break
		}
		var ev sensreadSensEvent
		if err := decodeSens(rec.RawSample, &ev); err != nil {
			t.Fatal(err)
		}
		p, _ := r.pathOf(&ev)
		got = append(got, p)
	}
	if len(got) != 1 || got[0] != allowed {
		t.Fatalf("reported %q, want only %q", got, allowed)
	}
	if kprobe {
		// The return probe takes the entry probe's notes (cat has one
		// thread: pid_tgid = pid<<32 | pid).
		for _, c := range []*exec.Cmd{refusedCat, allowedCat} {
			pid := uint64(c.Process.Pid) //nolint:gosec // pid fits
			var f uint64
			if err := r.maps.Opening.Lookup(pid<<32|pid, &f); err == nil {
				t.Fatalf("opening map keeps cat %d", pid)
			}
		}
	}
}

// With procmon's ring shared, a process's exec is read before its reads:
// the read is the new image's, not its parent's (device test: cat's read
// was reported as bash's).
func TestSensReadSharedRingOrder(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires root and kernel BTF")
	}
	p, err := openBPFProcMonitor()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r, err := openSensReader(p.objects.Events)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if r.reader != nil {
		t.Fatal("own ring while shared")
	}
	sec := filepath.Join(t.TempDir(), "sec")
	if err := os.MkdirAll(sec, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(sec, "key")
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(sec, &st); err != nil {
		t.Fatal(err)
	}
	r.paths, r.ids = []string{sec}, map[string]uint32{sec: 0}
	if err := r.maps.Watch.Put(st.Ino, uint32(0)); err != nil {
		t.Fatal(err)
	}
	if err := r.maps.Uids.Put(uint32(os.Geteuid()), uint8(1)); err != nil { //nolint:gosec // uid fits
		t.Fatal(err)
	}
	cmd := exec.Command("cat", key)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cat: %v %s", err, out)
	}
	pid := uint32(cmd.Process.Pid) //nolint:gosec // pid fits
	execAt, readAt := -1, -1
	deadline := time.Now().Add(3 * time.Second)
	p.reader.SetDeadline(deadline)
	for i := 0; readAt < 0 && time.Now().Before(deadline); i++ {
		rec, err := p.reader.Read()
		if err != nil {
			break
		}
		raw := rec.RawSample
		switch binary.NativeEndian.Uint32(raw) {
		case sensEventType:
			var ev sensreadSensEvent
			if err := decodeSens(raw, &ev); err != nil {
				t.Fatal(err)
			}
			if ev.Pid == pid {
				readAt = i
			}
		case 1:
			var ev procmonEvent
			if err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, &ev); err == nil && ev.Pid == pid && execAt < 0 {
				execAt = i
			}
		}
	}
	if execAt < 0 || readAt < 0 || execAt > readAt {
		t.Fatalf("exec at %d, read at %d", execAt, readAt)
	}
}

// The cost per open (GREYWATCH_SENS_BENCH=1, root): no program; the program
// with the uid not selected (early return); with the uid selected, a file
// outside every selected folder (the full parent walk) and a file under one
// (the walk plus an event). The test's own opens are used (self cleared).
func TestSensReadOverhead(t *testing.T) {
	if os.Getenv("GREYWATCH_SENS_BENCH") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_SENS_BENCH=1 and run as root")
	}
	dir := t.TempDir()
	plain := filepath.Join(dir, "a", "b", "c", "d", "e", "f")
	sec := filepath.Join(dir, "sec")
	for _, d := range []string{plain, sec} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	plainFile, secFile := filepath.Join(plain, "x"), filepath.Join(sec, "k")
	for _, p := range []string{plainFile, secFile} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const n = 200000
	perOpen := func(p string) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			fd, err := unix.Open(p, unix.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = unix.Close(fd)
		}
		return time.Since(start) / n
	}
	base := perOpen(plainFile)
	// GREYWATCH_SENS_KPROBE=1: the kprobe+kretprobe fallback.
	sensForceKprobe = os.Getenv("GREYWATCH_SENS_KPROBE") == "1"
	defer func() { sensForceKprobe = false }()
	r, err := openSensReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	_ = r.maps.Self.Put(uint32(0), uint32(0))
	// 40 selected entries, as two users' sensitive paths.
	for i := 0; i < 40; i++ {
		d := filepath.Join(dir, "w", strconv.Itoa(i))
		_ = os.MkdirAll(d, 0o700)
		var st unix.Stat_t
		if unix.Stat(d, &st) == nil {
			_ = r.maps.Watch.Put(st.Ino, uint32(i+1))
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(sec, &st); err != nil {
		t.Fatal(err)
	}
	r.paths = []string{sec}
	_ = r.maps.Watch.Put(st.Ino, uint32(0))
	otherUID := perOpen(plainFile)
	_ = r.maps.Uids.Put(uint32(os.Geteuid()), uint8(1)) //nolint:gosec // uid fits
	walk := perOpen(plainFile)
	// Drain the ring meanwhile so the matches are not lost.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			r.reader.SetDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = r.reader.Read()
		}
	}()
	match := perOpen(secFile)
	close(stop)
	t.Logf("%s: per open: no program %v; uid not selected %v (+%v); walk, no match %v (+%v); match %v (+%v)",
		r.kind, base, otherUID, otherUID-base, walk, walk-base, match, match-base)
}

// A read waits until the tree runs the image the kernel saw (fanotify's
// exec event can come after the read; device test: cat's read was named
// after bash), and after the wait it is reported with what the tree has.
func TestSensWaitsForImage(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	key, imgA, imgB := filepath.Join(ssh, "id"), filepath.Join(home, "sh"), filepath.Join(home, "cat")
	for _, p := range []string{key, imgA, imgB} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, sink := newMon(t, "", home)
	var kst, bst unix.Stat_t
	if unix.Stat(key, &kst) != nil || unix.Stat(imgB, &bst) != nil {
		t.Fatal("stat")
	}
	// Pids above pid_max: /proc never has them.
	const pid1, pid2 = 1<<22 + 101, 1<<22 + 102
	m.OnExec(pid1, engine.Identity{Path: imgA}, 7, testUID)
	r := &sensReader{paths: []string{ssh}}
	ev := sensEvent(0, 1, "id")
	ev.Pid, ev.Start, ev.Ino, ev.ExeIno, ev.Mode = pid1, 7, kst.Ino, bst.Ino, 1
	now := time.Now()
	pending := r.drain(m, []sensPending{{*ev, now.Add(sensImageWait)}}, now)
	if len(pending) != 1 || len(sink.drain()) != 0 {
		t.Fatal("reported before the image is known")
	}
	m.OnExec(pid1, engine.Identity{Path: imgB}, 7, testUID)
	pending = r.drain(m, pending, now)
	if frames := sink.drain(); len(pending) != 0 || len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Exe != imgB {
		t.Fatalf("after the exec: pending %d, frames %+v", len(pending), frames)
	}
	// The wait is over: reported with the tree's image.
	m.OnExec(pid2, engine.Identity{Path: imgA}, 8, testUID)
	ev2 := *ev
	ev2.Pid, ev2.Start = pid2, 8
	pending = r.drain(m, []sensPending{{ev2, now.Add(-time.Millisecond)}}, now)
	if frames := sink.drain(); len(pending) != 0 || len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Exe != imgA {
		t.Fatalf("after the wait: pending %d, frames %+v", len(pending), frames)
	}
}

func TestIsELFLoader(t *testing.T) {
	for p, want := range map[string]bool{
		"/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1": true,
		"/lib64/ld-linux-x86-64.so.2":                      true,
		"/lib/ld-musl-x86_64.so.1":                         true,
		"/lib/ld-linux.so.2":                               true,
		"/usr/lib/ld64.so.2":                               true,
		"/usr/bin/ld":                                      false,
		"/usr/bin/ld.bfd":                                  false,
		"/home/me/ld-linux.so.2":                           false,
		"/usr/lib/cargo/bin/coreutils/cat":                 false,
		"/usr/lib/libldap.so.2":                            false,
	} {
		if got := isELFLoader(p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

// A process gone before fanotify read its exec: the pending note names the
// image; when its file is the kernel's image, the read is the note's.
func TestSensImageFromPendingExec(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	key, imgA, imgB := filepath.Join(ssh, "id"), filepath.Join(home, "sh"), filepath.Join(home, "cat")
	for _, p := range []string{key, imgA, imgB} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, sink := newMon(t, "", home)
	var kst, bst unix.Stat_t
	if unix.Stat(key, &kst) != nil || unix.Stat(imgB, &bst) != nil {
		t.Fatal("stat")
	}
	const pid = 1<<22 + 103
	m.OnExec(pid, engine.Identity{Path: imgA}, 9, testUID)
	m.rt.lateMu.Lock()
	m.rt.pendingExec.put(pid, pendingExecNote{path: imgB, id: engine.Identity{Path: imgB}, valid: true, seen: time.Now()}, time.Now())
	m.rt.lateMu.Unlock()
	r := &sensReader{paths: []string{ssh}}
	ev := sensEvent(0, 1, "id")
	ev.Pid, ev.Start, ev.Ino, ev.ExeIno, ev.Mode = pid, 9, kst.Ino, bst.Ino, 1
	now := time.Now()
	pending := r.drain(m, []sensPending{{*ev, now.Add(sensImageWait)}}, now)
	if frames := sink.drain(); len(pending) != 0 || len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Exe != imgB {
		t.Fatalf("pending %d, frames %+v", len(pending), frames)
	}
}
