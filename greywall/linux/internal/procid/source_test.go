package procid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	eeprocid "github.com/GreyhavenHQ/greywatch/greywall/internal/procid"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

const bootID = "8a3c1f0e-1111-4222-8333-444455556666"

// fakeProc is a /proc tree under proc.Root.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/kernel/random"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sys/kernel/random/boot_id"), []byte(bootID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := proc.Root
	proc.Root = root
	t.Cleanup(func() { proc.Root = old })
	return &fakeProc{t: t, root: root}
}

// add creates /proc/<pid> running exe (a real file) with argv.
func (f *fakeProc) add(pid, ppid int, start uint64, exe string, argv ...string) {
	f.t.Helper()
	d := filepath.Join(f.root, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		f.t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (%s) S %d %s%d 0 0\n", pid, filepath.Base(exe), ppid, strings.Repeat("0 ", 17), start)
	must(f.t, os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o600))
	must(f.t, os.WriteFile(filepath.Join(d, "status"), []byte("Name:\tx\nUid:\t1000\t1000\t1000\t1000\n"), 0o600))
	must(f.t, os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(argv, "\x00")+"\x00"), 0o600))
	_ = os.Remove(filepath.Join(d, "exe"))
	must(f.t, os.Symlink(exe, filepath.Join(d, "exe")))
}

// cwd links /proc/<pid>/cwd to dir.
func (f *fakeProc) cwd(pid int, dir string) {
	f.t.Helper()
	link := filepath.Join(f.root, strconv.Itoa(pid), "cwd")
	_ = os.Remove(link)
	must(f.t, os.Symlink(dir, link))
}

func (f *fakeProc) remove(pid int) {
	must(f.t, os.RemoveAll(filepath.Join(f.root, strconv.Itoa(pid))))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func binary(t *testing.T, name, body string) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), name)
	must(t, os.WriteFile(path, []byte(body), 0o755)) //nolint:gosec // test executable
	h := sha256.Sum256([]byte(body))
	return path, hex.EncodeToString(h[:])
}

func startTap(t *testing.T, inScope func(uint32) bool) (*eeprocid.Tap, chan procinfo.Info) {
	t.Helper()
	out := make(chan procinfo.Info, 16)
	tap := New(proc.NewResolver(false), func(i procinfo.Info) { out <- i }, inScope)
	tap.Start()
	t.Cleanup(tap.Stop)
	return tap, out
}

func next(t *testing.T, out chan procinfo.Info) procinfo.Info {
	t.Helper()
	select {
	case i := <-out:
		return i
	case <-time.After(5 * time.Second):
		t.Fatal("no Info emitted")
	}
	return procinfo.Info{}
}

func none(t *testing.T, out chan procinfo.Info) {
	t.Helper()
	select {
	case i := <-out:
		t.Fatalf("unexpected Info %+v", i)
	case <-time.After(100 * time.Millisecond):
	}
}

func tag(uid uint32) *endpointwire.LocalTag {
	return &endpointwire.LocalTag{Profile: "default", UID: uid, Exe: "/usr/bin/curl", ExePath: "/usr/bin/curl"}
}

func TestExecThenFrame(t *testing.T) {
	fp := newFakeProc(t)
	curl, sum := binary(t, "curl", "curl image")
	bash, _ := binary(t, "bash", "bash image")
	fp.add(100, 1, 700, bash, "bash")
	fp.add(4242, 100, 777, curl, "curl", "-H", "Authorization: Bearer x", "https://example.com")
	fp.cwd(4242, "/home/u/work/app")
	tap, out := startTap(t, nil)

	// The exec is a row by itself, with its parent; the
	// parent, seen for the first time, too.
	tap.Exec(4242, 0, 777, "")
	// The session the net/fs frames of this process carry.
	session := proc.SessionID(4242, 777)
	if !strings.HasSuffix(session, ":4242:777") {
		t.Fatalf("session %q", session)
	}
	got, parent := next(t, out), next(t, out)
	if got.Session != session {
		got, parent = parent, got
	}
	if got.Session != session || got.PID != 4242 || got.PPID != 100 || got.UID != 1000 || got.Path != curl ||
		got.Hash != sum || got.Signature != procinfo.SigUnknown || !got.Started || got.ParentSession != proc.SessionID(100, 700) ||
		got.Cwd != "/home/u/work/app" {
		t.Fatalf("info %+v", got)
	}
	if strings.Join(got.Args, "|") != "curl|-H|Authorization: Bearer x|https://example.com" {
		t.Fatalf("args %q", got.Args)
	}
	now := time.Now().UnixMilli()
	if got.TS > now || now-got.TS > 5000 {
		t.Fatalf("ts %d, now %d", got.TS, now)
	}
	// No cwd link: "" (not an error).
	if parent.Session != proc.SessionID(100, 700) || parent.Started || parent.Path != bash || parent.UID != 1000 || parent.TS != got.TS ||
		parent.Cwd != "" {
		t.Fatalf("parent %+v", parent)
	}

	// Dedupe: the same session again that day, by any frame kind.
	tap.See(session, now, tag(1000))
	sink := eeprocid.Sink{Frames: nopFrames{}, Tap: tap}
	sink.FsEvent(endpointwire.FsEventFrame{TS: now + 1, SessionID: session, Local: tag(1000)})
	sink.NetEvent(endpointwire.NetEventFrame{TS: now + 2, SessionID: session, Local: tag(1000)})
	none(t, out)

	// The next day: once more, as a first sight in that day.
	tomorrow := now + 36*3600*1000
	sink.HTTPTxn(endpointwire.HTTPTxnFrame{TS: tomorrow, SessionID: session, Local: tag(1000)})
	got = next(t, out)
	if got.Started || got.TS != tomorrow || got.Session != session || len(got.Args) != 4 || got.Cwd != "/home/u/work/app" {
		t.Fatalf("next day %+v", got)
	}
}

func TestFirstSight(t *testing.T) {
	fp := newFakeProc(t)
	node, sum := binary(t, "node", "node image")
	fp.add(31, 1, 99, node, "node", "server.js")
	fp.cwd(31, "/srv/app")
	tap, out2 := startTap(t, nil)

	tap.See(proc.SessionID(31, 99), time.Now().UnixMilli(), tag(1001))
	got := next(t, out2)
	if got.Started || got.Path != node || got.Hash != sum || got.PPID != 1 || got.UID != 1001 ||
		strings.Join(got.Args, " ") != "node server.js" || got.Cwd != "/srv/app" {
		t.Fatalf("first sight %+v", got)
	}

	// A reused pid (another start time) is not that process: no /proc
	// identity, only the frame's.
	tap.See(proc.SessionID(31, 5), time.Now().UnixMilli(), tag(1001))
	got = next(t, out2)
	if got.Path != "/usr/bin/curl" || got.Args != nil || got.Hash != "" || got.PID != 31 || got.Signature != procinfo.SigUnknown {
		t.Fatalf("reused pid %+v", got)
	}
}

func TestGoneAfterExec(t *testing.T) {
	fp := newFakeProc(t)
	sh, sum := binary(t, "sh", "sh image")
	fp.add(50, 2, 10, sh, "sh", "-c", "true")
	fp.cwd(50, "/tmp/w")
	// The exec's uid (1000, from status) out of scope: a record only, no row.
	tap, out := startTap(t, func(uid uint32) bool { return uid == 1001 })
	tap.Exec(50, 0, 10, "")
	fp.remove(50)
	tap.See(proc.SessionID(50, 10), time.Now().UnixMilli(), tag(1001))
	got := next(t, out)
	if !got.Started || got.Path != sh || got.Hash != sum || strings.Join(got.Args, " ") != "sh -c true" || got.PPID != 2 ||
		got.Cwd != "/tmp/w" {
		t.Fatalf("gone %+v", got)
	}
}

func TestForkFramesBeforeExec(t *testing.T) {
	fp := newFakeProc(t)
	bash, _ := binary(t, "bash", "bash image")
	curl, _ := binary(t, "curl", "curl image 2")
	fp.add(60, 1, 20, bash, "bash")
	tap, out := startTap(t, nil)
	session := proc.SessionID(60, 20)
	tap.See(session, time.Now().UnixMilli(), tag(1000)) // the fork, still bash
	if got := next(t, out); got.Started || got.Path != bash {
		t.Fatalf("fork %+v", got)
	}
	fp.add(60, 1, 20, curl, "curl", "https://x")
	tap.Exec(60, 0, 20, "") // the same session executes curl: identified again
	if got := next(t, out); !got.Started || got.Path != curl || len(got.Args) != 2 {
		t.Fatalf("exec %+v", got)
	}
}

func TestScope(t *testing.T) {
	fp := newFakeProc(t)
	b, _ := binary(t, "b", "b")
	fp.add(70, 1, 30, b, "b")
	tap, out := startTap(t, func(uid uint32) bool { return uid >= 1000 })
	s := proc.SessionID(70, 30)
	tap.See(s, time.Now().UnixMilli(), tag(0))   // root: never stored
	tap.See(s, time.Now().UnixMilli(), tag(999)) // out of scope
	tap.See(s, time.Now().UnixMilli(), nil)      // frame with no local tag
	tap.See("", time.Now().UnixMilli(), tag(1000))
	none(t, out)

	// No sink (localsink without Proc): nothing runs.
	off := New(proc.NewResolver(false), nil, nil)
	off.Start()
	off.Exec(70, 0, 30, "")
	off.See(s, time.Now().UnixMilli(), tag(1000))
	off.Stop()
}

func TestAlive(t *testing.T) {
	fp := newFakeProc(t)
	b, _ := binary(t, "b", "b")
	fp.add(90, 1, 60, b, "b")
	fp.add(91, 1, 61, b, "b")
	// 91 has exited, not yet reaped.
	must(t, os.WriteFile(filepath.Join(fp.root, "91", "stat"), []byte("91 (b) Z 1 "+strings.Repeat("0 ", 17)+"61 0 0\n"), 0o600))
	for _, c := range []struct {
		s            string
		alive, known bool
	}{
		{proc.SessionID(90, 60), true, true},
		{proc.SessionID(90, 59), false, true}, // the pid is another process now
		{proc.SessionID(91, 61), false, true}, // zombie
		{proc.SessionID(92, 1), false, true},  // gone
		{"another-boot:90:60", false, true},
		{"x", false, false},
	} {
		if a, k := Alive(c.s); a != c.alive || k != c.known {
			t.Errorf("%s: %v %v", c.s, a, k)
		}
	}
}

type nopFrames struct{ eeprocid.Frames }

func (nopFrames) NetEvent(endpointwire.NetEventFrame) {}
func (nopFrames) HTTPTxn(endpointwire.HTTPTxnFrame)   {}
func (nopFrames) FsEvent(endpointwire.FsEventFrame)   {}
