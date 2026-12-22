//go:build linux && (386 || amd64 || arm64)

package fsmon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/bpfutil"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

// The sensitive-read source. fanotify
// marks whole filesystems and its FAN_OPEN does not say read or write, so
// reads under the sensitive paths come from bpf/sensread.bpf.c: the kernel
// reports a read open only under a selected folder or file (by inode), and
// this reader turns it into an "open" event with its access, through the
// fanotify path (late holding, local layer tag). While it runs it owns
// sensitive opens: a FAN_OPEN of a sensitive path is not also reported
// locally (it has no access, so no rule outcome).

// Pseudo fanotify bits for a sensitive read in the shared event path
// (handleFanEvent, the late queue, emitFanOps). fanotify uses the low 32 bits.
const (
	maskSensRead      uint64 = 1 << 48
	maskSensReadWrite uint64 = 1 << 49
	maskSens                 = maskSensRead | maskSensReadWrite
)

const (
	sensMaxBelow   = 8    // MAX_BELOW in sensread.bpf.c
	sensMaxEntries = 8192 // watch map size
	fmodeWrite     = 0x2
	sensRefreshGap = 30 * time.Second
)

// sensForceKprobe skips fexit (tests of the fallback).
var sensForceKprobe bool

type sensFexit struct {
	Prog *ebpf.Program `ebpf:"greywatch_sens_fexit"`
	sensreadMaps
}

type sensKprobe struct {
	Entry *ebpf.Program `ebpf:"greywatch_sens_kprobe"`
	Ret   *ebpf.Program `ebpf:"greywatch_sens_kretprobe"`
	sensreadMaps
}

type sensReader struct {
	maps    sensreadMaps
	progs   []*ebpf.Program
	links   []link.Link
	reader  *ringbuf.Reader
	kind    string // "fexit" or "kprobe"
	done    chan struct{}
	quit    chan struct{}
	quitter sync.Once
	kick    chan struct{}
	running bool
	// shared: the events go to procmon's ring (its reader passes them to
	// handleRaw); else this reader has its own.
	shared bool
	lost   uint64
	images inoCache // imageKnown's inode cache
	// queue carries the events (from procmon's reader, or readLoop) to run: the path
	// check and the event path (a stat, maybe an image hash) must not hold
	// up the process ring. The exec before a read is already applied when
	// the read is queued (procmon handles its ring in order).
	queue chan []byte

	mu    sync.Mutex
	ids   map[string]uint32 // path → entry id (stable while the reader runs)
	paths []string          // entry id → path
	inos  map[uint64]uint32 // the watch map's content
	uids  map[uint32]bool   // the uids map's content
	// want is every path the selection is built from (selected or
	// missing): a create or rename at one of them, or above one, rebuilds
	// the selection (a folder made or replaced after the last build).
	want atomic.Pointer[[]string]

	deep, unverified atomic.Uint64
}

// openSensReader loads and attaches the program: fexit, else kprobe and
// kretprobe. Both report an open after the LSM hooks, only if they let it
// go on (an open refused by BPF LSM enforcement, AppArmor or SELinux is not
// a read).
// procmonEvents is the eBPF process source's ring (nil: none): the events
// go there, in order with the process's exec, fork and exit.
func openSensReader(procmonEvents *ebpf.Map) (*sensReader, error) {
	if err := bpfutil.Prepare(); err != nil {
		return nil, err
	}
	spec, err := loadSensread()
	if err != nil {
		return nil, err
	}
	r := &sensReader{done: make(chan struct{}), quit: make(chan struct{}), kick: make(chan struct{}, 1), queue: make(chan []byte, sensQueueLen), ids: map[string]uint32{}, inos: map[uint64]uint32{}, uids: map[uint32]bool{}}
	var opts *ebpf.CollectionOptions
	if procmonEvents != nil {
		opts = &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{"events": procmonEvents}}
		r.shared = true
	}
	var fx sensFexit
	if sensForceKprobe {
		err = errors.New("kprobe forced (test)")
	} else if err = spec.LoadAndAssign(&fx, opts); err == nil {
		var l link.Link
		l, err = link.AttachTracing(link.TracingOptions{Program: fx.Prog})
		if err == nil {
			r.progs, r.links, r.maps, r.kind = []*ebpf.Program{fx.Prog}, []link.Link{l}, fx.sensreadMaps, "fexit"
		} else {
			_ = fx.Prog.Close()
			r.closeMaps(&fx.sensreadMaps)
		}
	}
	if r.kind == "" {
		fexitErr := err
		var kp sensKprobe
		if err = spec.LoadAndAssign(&kp, opts); err != nil {
			return nil, fmt.Errorf("load sensitive-read BPF (fexit: %v): %w", fexitErr, err)
		}
		r.progs, r.maps = []*ebpf.Program{kp.Entry, kp.Ret}, kp.sensreadMaps
		// The return probe first: an entry kept with no return probe
		// would stay in the opening map (LRU) for nothing.
		var ret link.Link
		if ret, err = link.Kretprobe("security_file_open", kp.Ret, nil); err == nil {
			r.links = append(r.links, ret)
			var entry link.Link
			if entry, err = link.Kprobe("security_file_open", kp.Entry, nil); err == nil {
				r.links = append(r.links, entry)
			}
		}
		if err != nil {
			r.close()
			return nil, fmt.Errorf("attach sensitive-read kprobe (fexit: %v): %w", fexitErr, err)
		}
		r.kind = "kprobe"
	}
	if err := r.maps.Self.Put(uint32(0), uint32(os.Getpid())); err != nil { //nolint:gosec // pid fits
		r.close()
		return nil, err
	}
	if !r.shared {
		if r.reader, err = ringbuf.NewReader(r.maps.Events); err != nil {
			r.close()
			return nil, err
		}
	}
	return r, nil
}

// closeMaps closes the program's maps but procmon's ring (shared).
func (r *sensReader) closeMaps(maps *sensreadMaps) {
	if r.shared {
		maps.Events = nil
	}
	_ = maps.Close()
}

func (r *sensReader) close() {
	r.quitter.Do(func() { close(r.quit) })
	for _, l := range r.links {
		_ = l.Close()
	}
	if r.reader != nil {
		_ = r.reader.Close()
	}
	if r.running {
		<-r.done
	}
	for _, p := range r.progs {
		_ = p.Close()
	}
	r.closeMaps(&r.maps)
}

// handleRaw takes a record (procmon's ring with type sensEventType, or its
// own ring) to run; a full queue counts it as lost.
func (r *sensReader) handleRaw(m *Monitor, raw []byte) {
	select {
	case r.queue <- bytes.Clone(raw):
	default:
		m.statBPFLost.Add(1)
	}
}

const sensQueueLen = 1024

// sensEventType is SENS_EVENT in sensread.bpf.c (procmon's are 1 to 3).
const sensEventType = 4

// checkCounts reports ring losses and deep matches.
func (r *sensReader) checkCounts(m *Monitor) {
	var c uint64
	if err := r.maps.Counts.Lookup(uint32(0), &c); err == nil && c > r.lost {
		logx.Logf(logx.FS, "sensitive-read events lost: %d", c-r.lost)
		m.statBPFLost.Add(c - r.lost)
		r.lost = c
	}
	if err := r.maps.Counts.Lookup(uint32(1), &c); err == nil {
		r.deep.Store(c)
	}
}

// run rebuilds the selection when kicked and every sensRefreshGap, checks
// the counters, and handles the events (from procmon's reader, or from its
// own ring through readLoop) in order, each once the tree knows its
// reader's image (imageKnown) or after sensImageWait.
func (r *sensReader) run(m *Monitor, stop <-chan struct{}) {
	defer close(r.done)
	go r.refreshLoop(m, stop)
	if r.reader != nil {
		go r.readLoop(m)
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var pending []sensPending
	for {
		var wake <-chan time.Time
		if len(pending) > 0 {
			wake = time.After(sensImagePoll)
		}
		select {
		case <-stop:
			return
		case <-r.quit:
			return
		case <-t.C:
			r.checkCounts(m)
		case raw := <-r.queue:
			var ev sensreadSensEvent
			if decodeSens(raw, &ev) == nil {
				pending = append(pending, sensPending{ev: ev, deadline: time.Now().Add(sensImageWait)})
			}
		case <-wake:
		}
		pending = r.drain(m, pending, time.Now())
	}
}

// readLoop moves the records of its own ring to the queue.
func (r *sensReader) readLoop(m *Monitor) {
	for {
		rec, err := r.reader.Read()
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil {
			logx.Logf(logx.FS, "sensitive-read reader failed: %v", err)
			m.sensOn.Store(false)
			return
		}
		r.handleRaw(m, rec.RawSample)
	}
}

// A read waits for its reader's image: fanotify's exec event names the
// image of a short-lived process (cat), and it may be read after the
// sensitive read (an image's first hash can take a while); until then the
// tree has the parent's image.
const (
	sensImageWait  = 2 * time.Second
	sensImagePoll  = 10 * time.Millisecond
	sensPendingMax = 1024
)

type sensPending struct {
	ev       sensreadSensEvent
	deadline time.Time
}

// drain handles the pending reads in order while the head's image is known,
// its wait is over, or too many wait.
func (r *sensReader) drain(m *Monitor, pending []sensPending, now time.Time) []sensPending {
	i := 0
	for ; i < len(pending); i++ {
		p := &pending[i]
		if now.Before(p.deadline) && len(pending)-i <= sensPendingMax && !r.imageKnown(m, &p.ev) {
			break
		}
		r.handle(m, &p.ev)
	}
	return append(pending[:0], pending[i:]...)
}

// imageKnown reports whether the tree's entry for the reader runs the
// image the kernel saw (by inode).
func (r *sensReader) imageKnown(m *Monitor, ev *sensreadSensEvent) bool {
	return m.imageReady(int32(ev.Pid), ev.Start, ev.ExeIno, sensImageWait, &r.images) //nolint:gosec // kernel pid_t
}

func decodeSens(raw []byte, ev *sensreadSensEvent) error {
	return binary.Read(bytes.NewReader(raw), binary.NativeEndian, ev)
}

// handle passes a verified read to the fanotify event path.
func (r *sensReader) handle(m *Monitor, ev *sensreadSensEvent) {
	p, ok := r.pathOf(ev)
	if !ok {
		r.unverified.Add(1)
		return
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil || st.Ino != ev.Ino {
		// The inode number of another filesystem, or the file moved or
		// went away since the open.
		r.unverified.Add(1)
		return
	}
	mask := maskSensRead
	if ev.Mode&fmodeWrite != 0 {
		mask = maskSensReadWrite
	}
	m.handleFanEvent(mask, int32(ev.Pid), func() (string, string, bool) { return p, "", true }) //nolint:gosec // kernel pid_t
}

// pathOf is the path of an event: its entry's path, then the names down to
// the file.
func (r *sensReader) pathOf(ev *sensreadSensEvent) (string, bool) {
	r.mu.Lock()
	if int(ev.Watch) >= len(r.paths) {
		r.mu.Unlock()
		return "", false
	}
	base := r.paths[ev.Watch]
	r.mu.Unlock()
	if ev.Below > sensMaxBelow {
		return "", false
	}
	parts := []string{base}
	for j := int(ev.Below) - 1; j >= 0; j-- {
		name := cString(ev.Names[j][:])
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			return "", false
		}
		parts = append(parts, name)
	}
	return path.Join(parts...), true
}

func cString(b []int8) string {
	out := make([]byte, 0, 32)
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

func (r *sensReader) refreshLoop(m *Monitor, stop <-chan struct{}) {
	t := time.NewTicker(sensRefreshGap)
	defer t.Stop()
	r.refresh(m)
	for {
		select {
		case <-stop:
			return
		case <-r.quit:
			return
		case <-t.C:
		case <-r.kick:
		}
		r.refresh(m)
	}
}

// requestRefresh asks for a new selection (never blocks).
func (r *sensReader) requestRefresh() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// wants reports whether a create or rename at p may change the selection:
// p is a path it is built from, or a folder above one.
func (r *sensReader) wants(p string) bool {
	w := r.want.Load()
	if w == nil || p == "" {
		return false
	}
	for _, s := range *w {
		if s == p || strings.HasPrefix(s, p+"/") {
			return true
		}
	}
	return false
}

// refresh builds the selection from the users' layers: each sensitive path
// that exists, by inode (stat follows a symbolic link: the kernel sees the
// target's folders), and the uids.
func (r *sensReader) refresh(m *Monitor) {
	var users []uint32
	if fn := m.localUIDs.Load(); fn != nil && *fn != nil {
		users = (*fn)()
	}
	inos := map[uint64]uint32{}
	uids := map[uint32]bool{}
	var want []string
	r.mu.Lock()
	ids, paths := r.ids, r.paths
	r.mu.Unlock()
	if len(paths) >= sensMaxEntries { // ids are never reused while running: start over
		ids, paths = map[string]uint32{}, nil
	}
	newIDs := map[string]uint32{}
	for k, v := range ids {
		newIDs[k] = v
	}
	newPaths := append([]string(nil), paths...)
	for _, uid := range users {
		l := m.localLayer(uid)
		if l == nil {
			continue
		}
		uids[uid] = true
		for _, p := range l.SensitivePaths() {
			if !filepath.IsAbs(p) {
				continue // "~" not expanded (no home)
			}
			p = filepath.Clean(p)
			want = append(want, p)
			var st unix.Stat_t
			if unix.Stat(p, &st) != nil {
				continue
			}
			if _, dup := inos[st.Ino]; dup {
				continue
			}
			id, ok := newIDs[p]
			if !ok {
				id = uint32(len(newPaths)) //nolint:gosec // bounded by sensMaxEntries
				newIDs[p] = id
				newPaths = append(newPaths, p)
			}
			inos[st.Ino] = id
		}
	}
	sort.Strings(want)
	// Paths first: an event names an id only after the map has it.
	r.mu.Lock()
	r.ids, r.paths = newIDs, newPaths
	oldInos, oldUIDs := r.inos, r.uids
	r.mu.Unlock()
	for ino, id := range inos {
		if old, ok := oldInos[ino]; !ok || old != id {
			if err := r.maps.Watch.Put(ino, id); err != nil {
				logx.Logf(logx.FS, "sensitive-read selection: %v", err)
			}
		}
	}
	for ino := range oldInos {
		if _, ok := inos[ino]; !ok {
			_ = r.maps.Watch.Delete(ino)
		}
	}
	for uid := range uids {
		if !oldUIDs[uid] {
			_ = r.maps.Uids.Put(uid, uint8(1))
		}
	}
	for uid := range oldUIDs {
		if !uids[uid] {
			_ = r.maps.Uids.Delete(uid)
		}
	}
	r.mu.Lock()
	r.inos, r.uids = inos, uids
	r.mu.Unlock()
	r.want.Store(&want)
}

// sensReadStatus is the source's state for Stats.
func (r *sensReader) status() (kind string, deep, unverified uint64) {
	return r.kind, r.deep.Load(), r.unverified.Load()
}
