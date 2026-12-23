package keylogctl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
)

type fakeFiles struct {
	mu      sync.Mutex
	dir     string
	envErr  error
	setEnv  []string
	cleared int
	removed int
	// block, if set, makes Open wait on it (after telling entered).
	block, entered chan struct{}
}

func (f *fakeFiles) Ensure(uint32) (string, error) {
	p := filepath.Join(f.dir, "keylog.txt")
	return p, os.WriteFile(p, nil, 0o600)
}

func (f *fakeFiles) Open(uint32) (*os.File, error) {
	if f.block != nil {
		f.entered <- struct{}{}
		<-f.block
	}
	return os.OpenFile(filepath.Join(f.dir, "keylog.txt"), os.O_RDWR, 0)
}

func (f *fakeFiles) Remove(uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed++
	return nil
}

func (f *fakeFiles) SetEnv(_ uint32, path string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.envErr != nil {
		return false, f.envErr
	}
	f.setEnv = append(f.setEnv, path)
	return true, nil
}

// ClearEnv removes something only after a SetEnv.
func (f *fakeFiles) ClearEnv(uint32) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.envErr != nil {
		return false, f.envErr
	}
	f.cleared++
	return len(f.setEnv) > 0, nil
}

// On and off follow the user's setting; session variables that could not
// be changed (a profile not loaded) are retried, and every change is
// announced once.
func TestController(t *testing.T) {
	users, err := host.New(host.Options{BaseDir: t.TempDir(), InScope: host.HumanUsers(1000, 60000)})
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	u := users.Get(1000)
	if u == nil {
		t.Fatal("no user")
	}
	files := &fakeFiles{dir: t.TempDir(), envErr: errors.New("profile not loaded")}
	k := New(users, files)
	var changed []uint32
	k.OnEnvChanged = func(uid uint32) { changed = append(changed, uid) }
	defer k.Close()

	set := func(on bool) {
		t.Helper()
		st := u.Store.Settings()
		st.KeylogCapture = on
		if err := u.Store.SetSettings(st); err != nil {
			t.Fatal(err)
		}
	}

	set(true)
	k.Apply(1000)
	if !k.Recording(1000) || len(files.setEnv) != 0 || len(changed) != 0 {
		t.Fatalf("on, env failing: recording %v set %v changed %v", k.Recording(1000), files.setEnv, changed)
	}
	k.RetryEnv() // still failing: nothing new
	files.envErr = nil
	k.RetryEnv()
	if len(files.setEnv) != 1 || len(changed) != 1 {
		t.Fatalf("retry: set %v changed %v", files.setEnv, changed)
	}
	k.Apply(1000) // on again, nothing pending: no environment work
	if len(files.setEnv) != 1 {
		t.Fatalf("repeat apply set the environment again: %v", files.setEnv)
	}

	set(false)
	k.Apply(1000)
	if k.Recording(1000) || files.cleared != 1 || files.removed != 1 || len(changed) != 2 {
		t.Fatalf("off: recording %v cleared %d removed %d changed %v", k.Recording(1000), files.cleared, files.removed, changed)
	}
	k.RetryEnv() // nothing pending
	if files.cleared != 1 {
		t.Fatal("retried without a failure")
	}
}

// Out of scope or unknown users are ignored.
func TestControllerOutOfScope(t *testing.T) {
	users, err := host.New(host.Options{BaseDir: t.TempDir(), InScope: host.HumanUsers(1000, 60000)})
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	files := &fakeFiles{dir: t.TempDir()}
	k := New(users, files)
	k.Apply(5)
	if files.removed != 0 || files.cleared != 0 || k.Recording(5) {
		t.Fatal("out-of-scope user touched")
	}
}

// A collector stuck reading the key file (for example the user's
// lock on it) does not hold turning the key log off.
func TestControllerOffWithStuckCollector(t *testing.T) {
	users, err := host.New(host.Options{BaseDir: t.TempDir(), InScope: host.HumanUsers(1000, 60000)})
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	u := users.Get(1000)
	old := closeWait
	closeWait = 200 * time.Millisecond
	defer func() { closeWait = old }()
	files := &fakeFiles{dir: t.TempDir(), block: make(chan struct{}), entered: make(chan struct{}, 1)}
	defer close(files.block)
	k := New(users, files)
	set := func(on bool) {
		st := u.Store.Settings()
		st.KeylogCapture = on
		if err := u.Store.SetSettings(st); err != nil {
			t.Fatal(err)
		}
	}
	set(true)
	k.Apply(1000)
	select {
	case <-files.entered: // the collector's tick read is stuck in Open
	case <-time.After(3 * Interval):
		t.Fatal("collector never read the key file")
	}
	set(false)
	start := time.Now()
	k.Apply(1000)
	if time.Since(start) > 2*time.Second || k.Recording(1000) || files.removed != 1 {
		t.Fatalf("off took %v, recording %v, removed %d", time.Since(start), k.Recording(1000), files.removed)
	}
}

type fakeSlots struct {
	mu   sync.Mutex
	gone []string
	off  []uint32
}

func (f *fakeSlots) RecordingGone(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gone = append(f.gone, id)
}

func (f *fakeSlots) RecordingsGone(uid uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.off = append(f.off, uid)
}

// The collector tells the recorder which connection
// it let go, also for a collector made before the recorder was set, and
// turning the key log off frees all of the user's slots.
func TestControllerSlots(t *testing.T) {
	users, err := host.New(host.Options{BaseDir: t.TempDir(), InScope: host.HumanUsers(1000, 60000)})
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	u := users.Get(1000)
	set := func(on bool) {
		st := u.Store.Settings()
		st.KeylogCapture = on
		if err := u.Store.SetSettings(st); err != nil {
			t.Fatal(err)
		}
	}
	k := New(users, &fakeFiles{dir: t.TempDir()})
	defer k.Close()
	set(true)
	k.Apply(1000) // the collector exists before the recorder is set
	slots := &fakeSlots{}
	k.SetSlots(slots)

	start := endpointwire.TLSChunkFrame{ConnID: "c1", Data: []byte{0x16, 0x03, 0x01}}
	if !k.Sink(1000, start) || !k.Sink(1000, endpointwire.TLSChunkFrame{ConnID: "c1", End: true, Chunks: [2]int{1, 0}}) {
		t.Fatal("frames refused")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		slots.mu.Lock()
		n := len(slots.gone)
		slots.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	slots.mu.Lock()
	gone := append([]string(nil), slots.gone...)
	slots.mu.Unlock()
	if len(gone) != 1 || gone[0] != "c1" {
		t.Fatalf("gone %v", gone)
	}

	set(false)
	k.Apply(1000)
	slots.mu.Lock()
	defer slots.mu.Unlock()
	if len(slots.off) != 1 || slots.off[0] != 1000 {
		t.Fatalf("off %v", slots.off)
	}
}

// An end frame the full queue refused is kept and put
// back on the next tick, so the collector lets the connection (and its
// recording slot) go then, not at the idle sweep (30 minutes for one that
// decrypts).
func TestRefusedEndRequeued(t *testing.T) {
	slots := &fakeSlots{}
	col := keylog.NewCollector(filepath.Join(t.TempDir(), "keylog.txt"), nil, nil)
	col.Gone = slots.RecordingGone
	ku := &user{path: "test", col: col, in: make(chan endpointwire.TLSChunkFrame, 1), stop: make(chan struct{}), done: make(chan struct{})}
	k := &Controller{on: map[uint32]*user{1000: ku}, envPending: map[uint32]bool{}}

	if !k.Sink(1000, endpointwire.TLSChunkFrame{ConnID: "c1", Data: []byte{0x16, 0x03, 0x01}}) {
		t.Fatal("first frame refused")
	}
	// The queue is full: the end frame is kept, not lost.
	if !k.Sink(1000, endpointwire.TLSChunkFrame{ConnID: "c1", End: true, Chunks: [2]int{1, 0}}) {
		t.Fatal("end frame neither queued nor kept")
	}
	// A chunk (not an end) is still refused when the queue is full.
	if k.Sink(1000, endpointwire.TLSChunkFrame{ConnID: "c2", Data: []byte{1}}) {
		t.Fatal("a chunk was kept")
	}
	col.Ingest(<-ku.in) // the collector reads the first frame
	if col.Len() != 1 {
		t.Fatalf("collector holds %d", col.Len())
	}
	ku.requeueEnds() // the tick
	col.Ingest(<-ku.in)
	if col.Len() != 0 {
		t.Fatalf("collector still holds %d connections after the end frame", col.Len())
	}
	slots.mu.Lock()
	defer slots.mu.Unlock()
	if len(slots.gone) != 1 || slots.gone[0] != "c1" {
		t.Fatalf("slots freed %v, want c1 at the end frame", slots.gone)
	}
	if len(ku.ends) != 0 {
		t.Fatalf("%d end frames still kept", len(ku.ends))
	}
}

// The kept list is bounded, and the frames that do not fit the queue stay
// for the next tick in their order.
func TestRequeueEndsBounded(t *testing.T) {
	ku := &user{in: make(chan endpointwire.TLSChunkFrame, 2)}
	for i := range maxPendingEnds {
		if !ku.keepEnd(endpointwire.TLSChunkFrame{ConnID: fmt.Sprint(i), End: true}) {
			t.Fatalf("end %d not kept", i)
		}
	}
	if ku.keepEnd(endpointwire.TLSChunkFrame{ConnID: "over", End: true}) {
		t.Fatal("kept past the bound")
	}
	ku.requeueEnds()
	if a, b := <-ku.in, <-ku.in; a.ConnID != "0" || b.ConnID != "1" || len(ku.ends) != maxPendingEnds-2 || ku.ends[0].ConnID != "2" {
		t.Fatalf("requeued %s %s, %d kept, next %s", a.ConnID, b.ConnID, len(ku.ends), ku.ends[0].ConnID)
	}
}

// The collector's own loop puts a kept end frame back on its tick
// (Interval), and the slot is freed then.
func TestRefusedEndRequeuedByRun(t *testing.T) {
	slots := &fakeSlots{}
	col := keylog.NewCollector(filepath.Join(t.TempDir(), "keylog.txt"), nil, nil)
	col.Gone = slots.RecordingGone
	ku := &user{path: "test", col: col, in: make(chan endpointwire.TLSChunkFrame, 1), stop: make(chan struct{}), done: make(chan struct{})}
	k := &Controller{on: map[uint32]*user{1000: ku}, envPending: map[uint32]bool{}}
	// Before the loop runs: the first frame fills the queue, the end frame
	// is kept.
	if !k.Sink(1000, endpointwire.TLSChunkFrame{ConnID: "c1", Data: []byte{0x16, 0x03, 0x01}}) ||
		!k.Sink(1000, endpointwire.TLSChunkFrame{ConnID: "c1", End: true, Chunks: [2]int{1, 0}}) {
		t.Fatal("frames refused")
	}
	go ku.run()
	defer ku.close()
	deadline := time.Now().Add(3 * Interval)
	for {
		slots.mu.Lock()
		n := len(slots.gone)
		slots.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not freed within %v: the tick did not put the end frame back", 3*Interval)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
