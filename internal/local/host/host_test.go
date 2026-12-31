package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
)

func TestUsersOpenPerUID(t *testing.T) {
	base := t.TempDir()
	flushed := make(chan uint32, 8)
	us, err := New(Options{
		BaseDir: base,
		InScope: HumanUsers(1000, 60000),
		OnFlush: func(uid uint32, rows int) { flushed <- uid },
	})
	if err != nil {
		t.Fatal(err)
	}
	if us.Get(0) != nil || us.Get(999) != nil || us.Get(65534) != nil {
		t.Fatal("root, a service uid or nobody got a store")
	}
	a, b := us.Get(1000), us.Get(1001)
	if a == nil || b == nil || a == b || us.Get(1000) != a {
		t.Fatal("per-uid stores")
	}
	if a.Dir != filepath.Join(base, "1000") {
		t.Fatalf("dir %s", a.Dir)
	}
	for _, d := range []string{a.Dir, filepath.Join(a.Dir, KeyFile)} {
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if st.IsDir() {
			want = 0o700
		}
		if st.Mode().Perm() != want {
			t.Fatalf("%s mode %v", d, st.Mode().Perm())
		}
	}
	a.Writer.Net(endpointwire.NetEventFrame{TS: time.Now().UnixMilli(), SessionID: "s:1:1"})
	select {
	case uid := <-flushed:
		if uid != 1000 {
			t.Fatalf("flush for %d", uid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no flush")
	}
	if len(us.Opened()) != 2 {
		t.Fatalf("opened %v", us.Opened())
	}

	// The key survives a restart: the same public key seals.
	id := a.Key.ID()
	us.Close()
	if us.Get(1000) != nil {
		t.Fatal("Get after Close")
	}
	us2, err := New(Options{BaseDir: base})
	if err != nil {
		t.Fatal(err)
	}
	defer us2.Close()
	a2 := us2.Get(1000)
	if a2 == nil || a2.Key.ID() != id {
		t.Fatal("key changed across restarts")
	}
	priv, err := a2.PrivateKey()
	if err != nil || a2.Key.Unlock(priv, time.Minute) != nil || !a2.Key.Unlocked() {
		t.Fatalf("unlock with the key file: %v", err)
	}
}

func TestUsersOpenFailureIsRetriedSlowly(t *testing.T) {
	base := t.TempDir()
	// A file where the uid's folder should be: the open fails.
	if err := os.WriteFile(filepath.Join(base, "1000"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var errs int
	us, _ := New(Options{BaseDir: base, OnError: func(uint32, error) { errs++ }})
	defer us.Close()
	first := us.Get(1000)
	second := us.Get(1000) // within the retry window: no second open
	if first != nil || second != nil {
		t.Fatal("opened")
	}
	if errs != 1 {
		t.Fatalf("errors reported %d times, want once per minute", errs)
	}
}

// A learned bypass is persisted in the uid's folder and loaded again at the
// next open; expired entries are dropped.
func TestUsersLearnedBypass(t *testing.T) {
	base := t.TempDir()
	us, err := New(Options{BaseDir: base})
	if err != nil {
		t.Fatal(err)
	}
	u := us.Get(1000)
	now := time.Now()
	if err := u.Learn(bypass.Entry{Exe: "deb:app", Host: "pinned.test", Since: now.UnixMilli(), Reason: audit.ClientAlert}); err != nil {
		t.Fatal(err)
	}
	old := bypass.Entry{Exe: "deb:old", Host: "h", Since: now.Add(-bypass.TTL - time.Hour).UnixMilli()}
	if err := u.Learn(old); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(u.Dir, LearnedFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", st, err)
	}
	if got := u.LearnedEntries(); len(got) != 1 || got[0].Host != "pinned.test" {
		t.Fatalf("entries %+v", got)
	}
	us.Close()
	us2, _ := New(Options{BaseDir: base})
	defer us2.Close()
	u2 := us2.Get(1000)
	if !u2.Learned.Has("deb:app", "pinned.test", now) || u2.Learned.Has("deb:old", "h", now) {
		t.Fatal("not reloaded at open")
	}
	if us2.Get(1001).Learned.Has("deb:app", "pinned.test", now) {
		t.Fatal("another uid got the entry")
	}
}

// A removal that comes after a new entry of the pair was stored keeps the
// new entry.
func TestUsersForgetLearned(t *testing.T) {
	u := &User{Dir: t.TempDir()}
	now := time.Now()
	old := bypass.Entry{Exe: "deb:app", Host: "ai.test", Since: now.Add(-time.Hour).UnixMilli(), Reason: audit.ClientAlert}
	if err := u.Learn(old); err != nil {
		t.Fatal(err)
	}
	ended := now.Add(-time.Minute).UnixMilli()
	// In order: the removal, then the new entry.
	if err := u.Forget("deb:app", "ai.test", ended); err != nil {
		t.Fatal(err)
	}
	if got := u.LearnedEntries(); len(got) != 0 {
		t.Fatalf("the ended entry stays: %+v", got)
	}
	// Out of order: the new entry (learned at the time of the removal or
	// after it) is stored first.
	for _, since := range []int64{ended, now.UnixMilli()} {
		if err := u.Learn(old); err != nil {
			t.Fatal(err)
		}
		repl := bypass.Entry{Exe: "deb:app", Host: "ai.test", Since: since, Reason: audit.ClientAlert}
		if err := u.Learn(repl); err != nil {
			t.Fatal(err)
		}
		if err := u.Forget("deb:app", "ai.test", ended); err != nil {
			t.Fatal(err)
		}
		if got := u.LearnedEntries(); len(got) != 1 || got[0].Since != since {
			t.Fatalf("the new entry (since %d) is gone: %+v", since, got)
		}
		if err := u.Forget("deb:app", "ai.test", 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseUIDRange(t *testing.T) {
	for in, want := range map[string][2]uint32{
		"":                              {DefaultUIDMin, DefaultUIDMax},
		"UID_MIN 1000\nUID_MAX 60000\n": {1000, 60000},
		"# comment\nUID_MIN\t\t500\n":   {500, DefaultUIDMax},
		"UID_MIN x\nUID_MAX 0\n":        {DefaultUIDMin, DefaultUIDMax},
		"SYS_UID_MIN 100\nUID_MIN  2000\nSUB_UID_MIN 100000\nUID_MAX 70000\n": {2000, 70000},
	} {
		if lo, hi := ParseUIDRange(strings.NewReader(in)); lo != want[0] || hi != want[1] {
			t.Errorf("%q: %d..%d, want %v", in, lo, hi, want)
		}
	}
	in := HumanUsers(1000, 60000)
	for uid, ok := range map[uint32]bool{999: false, 1000: true, 60000: true, 60578: false, 65534: false, 100000: false, 61184: false} {
		if in(uid) != ok {
			t.Errorf("uid %d in scope %v", uid, !ok)
		}
	}
}

// The box key is written durably: a temp file left by a crash does not stop
// the next open, no temp file stays, and an existing key is never replaced.
func TestBoxKeyDurableWrite(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "1000")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, KeyFile)
	if err := os.WriteFile(key+".tmp", []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	us, err := New(Options{BaseDir: base})
	if err != nil {
		t.Fatal(err)
	}
	defer us.Close()
	if us.Get(1000) == nil {
		t.Fatal("store did not open with a stale temp key")
	}
	if _, err := os.Stat(key + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp key left: %v", err)
	}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDurable(key, []byte("other"), false); err == nil {
		t.Fatal("existing key replaced")
	}
	if after, _ := os.ReadFile(key); string(after) != string(before) {
		t.Fatal("key changed")
	}
	if err := writeDurable(filepath.Join(dir, "x"), []byte("a"), true); err != nil {
		t.Fatal(err)
	}
	if err := writeDurable(filepath.Join(dir, "x"), []byte("b"), true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "x")); string(b) != "b" {
		t.Fatalf("replace: %q", b)
	}
}
