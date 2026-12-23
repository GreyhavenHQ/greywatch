//go:build linux

package fsmon

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

func requireLocalEnforce(t *testing.T) {
	t.Helper()
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires root and the BPF LSM")
	}
	lsms, _ := os.ReadFile("/sys/kernel/security/lsm")
	if !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
		t.Skipf("BPF LSM not active (%q)", lsms)
	}
}

// localKernelFixture is a test folder with rule paths, a copy of cat that
// an exception names, and an enforcer whose policy is root's (the test
// runs as root; the test process itself is the daemon, not checked).
type localKernelFixture struct {
	dir, owner string
	m          *Monitor
	sink       *recSink
	e          *localEnforcer
}

func newLocalKernelFixture(t *testing.T, layerFor func(dir, owner string) string) *localKernelFixture {
	t.Helper()
	f := &localKernelFixture{dir: t.TempDir(), sink: &recSink{}}
	for _, d := range []string{"sec", "other", "g/a/b", "w", "bin", "locked"} {
		if err := os.MkdirAll(filepath.Join(f.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"sec/key", "other/f", "g/a/b/x.key", "g/a/b/x.txt", "w/f", "locked/f", "other/g"} {
		if err := os.WriteFile(filepath.Join(f.dir, p), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(cat)
	body, err := os.ReadFile(real)
	if err != nil {
		t.Fatal(err)
	}
	f.owner = filepath.Join(f.dir, "bin", "owner-cat")
	if err := os.WriteFile(f.owner, body, 0o755); err != nil {
		t.Fatal(err)
	}
	pf, err := profile.Parse([]byte(layerFor(f.dir, f.owner)))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(pf, profile.Options{Home: "/root"})
	if err != nil {
		t.Fatal(err)
	}
	f.m = New(f.sink, nil)
	f.m.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == 0 {
			return l
		}
		return nil
	}, func() bool { return false })
	f.m.SetLocalUIDs(func() []uint32 { return []uint32{0} })
	if f.e, err = openLocalEnforcer(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.e.close)
	f.e.refresh(f.m)
	if msg := f.e.installErr.Load(); msg != nil {
		t.Fatal(*msg)
	}
	return f
}

// records reads the program's records for up to d.
func (f *localKernelFixture) records(t *testing.T, d time.Duration) []localfsLocalEvent {
	t.Helper()
	var out []localfsLocalEvent
	f.e.reader.SetDeadline(time.Now().Add(d))
	for {
		rec, err := f.e.reader.Read()
		if err != nil {
			return out
		}
		var ev localfsLocalEvent
		if err := decodeLocal(rec.RawSample, &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

const localBlockLayer = `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[
	{"action":"deny","paths":["%[1]s/sec"],"ops":["read"],"except":[{"path":"%[2]s"}]},
	{"action":"deny","paths":["%[1]s/g/**/*.key"],"ops":["read"]}]}}`

// Block: the kernel refuses reads the all-programs chain denies, lets the
// exception's program and other files through, reports each refusal with
// its rule, and does not check the daemon itself.
func TestLocalEnforceBlock(t *testing.T) {
	requireLocalEnforce(t)
	f := newLocalKernelFixture(t, func(dir, owner string) string { return fmt.Sprintf(localBlockLayer, dir, owner) })
	key := filepath.Join(f.dir, "sec", "key")
	if out, err := runCmd("cat", key); err == nil || !strings.Contains(out, "not permitted") {
		t.Fatalf("cat of a denied file: %v %s", err, out)
	}
	if out, err := runCmd("ls", filepath.Join(f.dir, "sec")); err == nil {
		t.Fatalf("listing a denied folder: %s", out)
	}
	if out, err := runCmd(f.owner, key); err != nil {
		t.Fatalf("the exception's program: %v %s", err, out)
	}
	if out, err := runCmd("cat", filepath.Join(f.dir, "other", "f"), filepath.Join(f.dir, "g/a/b/x.txt")); err != nil {
		t.Fatalf("other files: %v %s", err, out)
	}
	if out, err := runCmd("cat", filepath.Join(f.dir, "g/a/b/x.key")); err == nil {
		t.Fatalf("glob rule: %s", out)
	}
	if _, err := os.ReadFile(key); err != nil {
		t.Fatalf("the daemon's own read: %v", err)
	}
	recs := f.records(t, time.Second)
	got := map[string]localfsLocalEvent{}
	for _, r := range recs {
		got[localCString(r.Path[:])] = r
	}
	if r, ok := got[key]; !ok || r.Verdict != localBlock || r.Chain != 1 || r.Rule != 0 {
		t.Fatalf("record of the refused read: %+v (all %d)", r, len(recs))
	}
	if r, ok := got[filepath.Join(f.dir, "g/a/b/x.key")]; !ok || r.Verdict != localBlock || r.Rule != 1 {
		t.Fatalf("record of the glob rule: %+v", r)
	}
	if r, ok := got[filepath.Join(f.dir, "sec")]; !ok || r.IsDir != 1 {
		t.Fatalf("record of the folder: %+v", r)
	}
	// The row: deny, with the rule ref.
	f.e.handle(f.m, ptr(got[key]))
	frames := f.sink.drain()
	if len(frames) != 1 || frames[0].Local == nil || frames[0].Local.Result != engine.ResultDeny || frames[0].Local.Rule != "local:all/fs/0" {
		t.Fatalf("frames %+v", frames)
	}
	var st LocalEnforceStats = f.e.status()
	if st.Refused < 3 || st.State != "bpf_lsm" {
		t.Fatalf("status %+v", st)
	}
}

func ptr[T any](v T) *T { return &v }

// A process of a program profile: the daemon writes its profile into the
// kernel; a child forked after that has it too, and the profile's Watch
// rule reports its read (allowed).
func TestLocalEnforceProfileWatch(t *testing.T) {
	requireLocalEnforce(t)
	f := newLocalKernelFixture(t, func(dir, owner string) string {
		return fmt.Sprintf(`{"version":1,"profiles":[{"id":"agent","rules":[{"path":"/opt/agent"}],"fs_enforcement_mode":"shadow",
			"fs_rules":[{"action":"deny","paths":["%[1]s/w"],"ops":["read"]}]}]}`, dir)
	})
	wf := filepath.Join(f.dir, "w", "f")
	// No profile: nothing reported.
	if out, err := runCmd("cat", wf); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	// A shell that waits, is moved to the profile, then runs cat.
	ready := filepath.Join(f.dir, "go")
	cmd := exec.Command("sh", "-c", fmt.Sprintf("while [ ! -e %s ]; do sleep 0.05; done; cat %s", ready, wf))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	info, err := proc.StatIdentity(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	f.e.mu.Lock()
	f.e.writeProc(int32(cmd.Process.Pid), procInfo{uid: 0, start: info.StartTime, local: "agent"}) //nolint:gosec // pid fits
	f.e.mu.Unlock()
	if err := os.WriteFile(ready, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("watched read must succeed: %v", err)
	}
	recs := f.records(t, time.Second)
	if len(recs) != 1 || localCString(recs[0].Path[:]) != wf || recs[0].Verdict != localWatch || recs[0].Chain != 0 || recs[0].Profile == 0 {
		t.Fatalf("records %+v", recs)
	}
	f.e.handle(f.m, &recs[0])
	frames := f.sink.drain()
	if len(frames) != 1 || frames[0].Local.Result != engine.ResultWouldDeny || frames[0].Local.Rule != "local:agent/fs/0" {
		t.Fatalf("frames %+v", frames)
	}
}

// A reader in another mount namespace (its paths are not the rules'
// paths): refused under a folder a Block rule names exactly.
func TestLocalEnforceOtherNamespace(t *testing.T) {
	requireLocalEnforce(t)
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("no unshare")
	}
	f := newLocalKernelFixture(t, func(dir, owner string) string { return fmt.Sprintf(localBlockLayer, dir, owner) })
	key := filepath.Join(f.dir, "sec", "key")
	if out, err := runCmd("unshare", "-m", f.owner, key); err == nil {
		t.Fatalf("exception's program in another namespace: %s", out)
	}
	if out, err := runCmd("unshare", "-m", "cat", filepath.Join(f.dir, "other", "f")); err != nil {
		t.Fatalf("other file in another namespace: %v %s", err, out)
	}
	recs := f.records(t, time.Second)
	if len(recs) != 1 || recs[0].Verdict != 4 {
		t.Fatalf("records %+v", recs)
	}
}

// The real presets (secrets and env_history: two automata) in a test
// home: a private key is refused to cat and readable by ssh-keygen (its
// owner); public files stay readable; a .kdbx file is reported (Watch).
func TestLocalEnforcePresets(t *testing.T) {
	requireLocalEnforce(t)
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	home := t.TempDir()
	key := filepath.Join(home, ".ssh", "id_ed25519")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := runCmd(keygen, "-q", "-t", "ed25519", "-N", "", "-f", key); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, p := range []string{".ssh/config", "db/pw.kdbx", "notes.txt"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(home, p)), 0o755)
		if err := os.WriteFile(filepath.Join(home, p), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pf, err := profile.Parse([]byte(`{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(pf, profile.Options{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	m := New(&recSink{}, nil)
	m.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == 0 {
			return l
		}
		return nil
	}, func() bool { return false })
	m.SetLocalUIDs(func() []uint32 { return []uint32{0} })
	e, err := openLocalEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.refresh(m)
	if msg := e.installErr.Load(); msg != nil {
		t.Fatal(*msg)
	}
	if u := e.users[0]; u == nil || len(u.policy.all.groups) < 2 {
		t.Fatalf("expected the chain in several automata: %+v", u)
	}
	if out, err := runCmd("cat", key); err == nil || !strings.Contains(out, "not permitted") {
		t.Fatalf("cat of the private key: %v %s", err, out)
	}
	if out, err := runCmd(keygen, "-y", "-f", key); err != nil || !strings.HasPrefix(out, "ssh-ed25519 ") {
		t.Fatalf("ssh-keygen (owner): %v %s", err, out)
	}
	if out, err := runCmd("cat", key+".pub", filepath.Join(home, ".ssh/config"), filepath.Join(home, "notes.txt")); err != nil {
		t.Fatalf("public files: %v %s", err, out)
	}
	// "/**/*.kdbx" has no path prefix: on the all-programs card it is a
	// Watch rule (EnforceableAll, as on macOS): read, and reported.
	if out, err := runCmd("cat", filepath.Join(home, "db/pw.kdbx")); err != nil {
		t.Fatalf("kdbx (Watch): %v %s", err, out)
	}
	st := e.status()
	if st.Refused < 1 || st.Watched < 1 {
		t.Fatalf("status %+v", st)
	}
	t.Logf("status %+v", st)
}

// Cost per open (GREYWATCH_LOCAL_BENCH=1): no program; the program with
// another user's rules; this user's secrets and env_history with a file
// the prefilter drops; a file the prefilter passes and no rule denies; a
// file a rule refuses.
func TestLocalEnforceOverhead(t *testing.T) {
	requireLocalEnforce(t)
	if os.Getenv("GREYWATCH_LOCAL_BENCH") == "" {
		t.Skip("set GREYWATCH_LOCAL_BENCH=1")
	}
	home := t.TempDir()
	plain := filepath.Join(home, "a", "b", "c", "d", "e", "x.txt")
	cfg := filepath.Join(home, ".ssh", "config")
	key := filepath.Join(home, ".ssh", "id_ed25519")
	for _, p := range []string{plain, cfg, key} {
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const n = 200000
	perOpen := func(p string) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			fd, err := unix.Open(p, unix.O_RDONLY, 0)
			if err == nil {
				_ = unix.Close(fd)
			}
		}
		return time.Since(start) / n
	}
	// A create and a delete of a new file under the plain folder (classes
	// env_history covers).
	cycleDir := filepath.Dir(plain)
	perCycle := func() time.Duration {
		const k = 50000
		name := filepath.Join(cycleDir, "c.tmp")
		start := time.Now()
		for i := 0; i < k; i++ {
			fd, err := unix.Open(name, unix.O_WRONLY|unix.O_CREAT, 0o600)
			if err == nil {
				_ = unix.Close(fd)
			}
			_ = unix.Unlink(name)
		}
		return time.Since(start) / k
	}
	base := perOpen(plain)
	baseCycle := perCycle()
	pf, _ := profile.Parse([]byte(`{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history"]}}`))
	l, err := profile.Compile(pf, profile.Options{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	uids := []uint32{12345}
	m := New(&recSink{}, nil)
	m.SetLocalLayers(func(uint32) *profile.Layer { return l }, func() bool { return false })
	m.SetLocalUIDs(func() []uint32 { return uids })
	e, err := openLocalEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.refresh(m)
	// The test process is the daemon (not checked): measure as a child.
	_ = e.objs.Settings.Put(uint32(0), localfsConfig{Self: 0, MntNs: func() uint32 {
		var st unix.Stat_t
		_ = unix.Stat("/proc/1/ns/mnt", &st)
		return uint32(st.Ino) //nolint:gosec // nsfs inode fits
	}()})
	other := perOpen(plain)
	uids = []uint32{0}
	e.refresh(m)
	drop := perOpen(plain)
	cycle := perCycle()
	pass := perOpen(cfg)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			e.reader.SetDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = e.reader.Read()
		}
	}()
	refuse := perOpen(key)
	close(stop)
	t.Logf("per open: no program %v; other user's rules %v (+%v); prefilter drops %v (+%v); prefilter passes, no rule %v (+%v); refused %v (+%v)",
		base, other, other-base, drop, drop-base, pass, pass-base, refuse, refuse-base)
	t.Logf("per create+delete: no program %v; prefilter drops %v (+%v)", baseCycle, cycle, cycle-baseCycle)
}

// The change operations: in a folder whose changes a Block rule
// denies, every kind is refused with its operation name; outside it, each
// works. A hard link of a read-denied file is refused (its source).
func TestLocalEnforceChanges(t *testing.T) {
	requireLocalEnforce(t)
	f := newLocalKernelFixture(t, func(dir, owner string) string {
		return fmt.Sprintf(`{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[
			{"action":"deny","paths":["%[1]s/sec"],"ops":["read","rename"]},
			{"action":"deny","paths":["%[1]s/locked"],"ops":["write","create","delete","rename","setattr"]}]}}`, dir)
	})
	d := f.dir
	locked, other := filepath.Join(d, "locked"), filepath.Join(d, "other")
	refused := []struct {
		name string
		args []string
		op   string
	}{
		{"write", []string{"sh", "-c", "echo x >> " + locked + "/f"}, "open"},
		{"truncate", []string{"truncate", "-s", "0", locked + "/f"}, ""},
		{"create", []string{"touch", locked + "/new"}, "create"},
		{"mkdir", []string{"mkdir", locked + "/dir"}, "mkdir"},
		{"symlink", []string{"ln", "-s", "x", locked + "/sym"}, "symlink"},
		{"delete", []string{"rm", locked + "/f"}, "unlink"},
		{"rename out", []string{"mv", locked + "/f", other + "/moved"}, "rename"},
		{"rename in", []string{"mv", other + "/g", locked + "/g"}, "rename"},
		{"chmod", []string{"chmod", "600", locked + "/f"}, "setattr"},
		{"link of a read-denied file", []string{"ln", d + "/sec/key", other + "/k"}, ""},
		{"rename of a read-denied file", []string{"mv", d + "/sec/key", other + "/k"}, "rename"},
	}
	for _, c := range refused {
		if out, err := runCmd(c.args[0], c.args[1:]...); err == nil {
			t.Errorf("%s: not refused: %s", c.name, out)
		}
	}
	for _, args := range [][]string{
		{"sh", "-c", "echo x >> " + other + "/f"}, {"touch", other + "/new"}, {"mkdir", other + "/dir"},
		{"ln", "-s", "x", other + "/sym"}, {"chmod", "600", other + "/f"}, {"mv", other + "/new", other + "/new2"},
		{"rm", other + "/new2"}, {"cat", locked + "/f"},
	} {
		if out, err := runCmd(args[0], args[1:]...); err != nil {
			t.Errorf("%v: %v %s", args, err, out)
		}
	}
	recs := f.records(t, time.Second)
	ops := map[string]bool{}
	for i := range recs {
		f.e.handle(f.m, &recs[i])
	}
	for _, fr := range f.sink.drain() {
		if fr.Local != nil && fr.Local.Result == engine.ResultDeny {
			ops[fr.Payload.Op] = true
		}
	}
	for _, c := range refused {
		if c.op != "" && !ops[c.op] {
			t.Errorf("no deny row for %s (%s); rows %v", c.name, c.op, ops)
		}
	}
	if st := f.e.status(); st.Refused < 9 {
		t.Errorf("status %+v", st)
	}
}

// Every program of the object is attached (a new hook cannot be left out).
func TestLocalEnforceAttachesAll(t *testing.T) {
	requireLocalEnforce(t)
	e, err := openLocalEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	spec, err := loadLocalfs()
	if err != nil {
		t.Fatal(err)
	}
	if len(e.links) != len(spec.Programs) {
		t.Fatalf("%d links for %d programs", len(e.links), len(spec.Programs))
	}
}
