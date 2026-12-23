// Package keylogctl runs the key-log tier per user for a host service with one store per
// user (greywatchd on Linux). For each user whose
// switch is on it keeps the key file and the session variables in place
// (through the platform's Files) and a collector that decrypts the flows
// netcap records into the user's store.
package keylogctl

import (
	"context"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/netcap"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
)

const (
	// Interval is how often the key file is read and emptied.
	Interval = 2 * time.Second
	// queue bounds the chunks waiting for a user's collector.
	queue = 1024
	// maxPendingEnds bounds the end frames a full queue refused, kept for
	// the next tick. A recorder sends one only for a flow the collector
	// holds, and netcap holds at most 64 per user (recUserMax).
	maxPendingEnds = 256
)

// Files is the platform's side for one user: the key file in a folder the
// user controls (the service opens it without following links and checks
// its owner), and the session variables that point programs at it.
type Files interface {
	// Ensure creates the key file (the user's, private) if needed and
	// returns its path.
	Ensure(uid uint32) (string, error)
	// Open opens the existing key file for the collector.
	Open(uid uint32) (*os.File, error)
	// Remove removes the key file; a missing one is not an error.
	Remove(uid uint32) error
	// SetEnv points the user's session variables at path; changed says
	// whether anything was written.
	SetEnv(uid uint32, path string) (changed bool, err error)
	// ClearEnv removes the session variables that hold our values; changed
	// says whether anything was removed.
	ClearEnv(uid uint32) (changed bool, err error)
}

// Slots is the recorder's count of each user's recorded connections
// (netcap.Capture). A collector tells it which connections it no longer
// holds.
type Slots interface {
	// RecordingGone: the collector let connID go.
	RecordingGone(connID string)
	// RecordingsGone: uid's collector stopped; it holds none.
	RecordingsGone(uid uint32)
}

type slotsRef struct{ Slots }

// Controller is the key-log tier of every user.
type Controller struct {
	users *host.Users
	files Files
	// slots is set by Connect; collectors made before it read it when a
	// connection goes.
	slots atomic.Pointer[slotsRef]
	// OnEnvChanged is told when a user's session variables changed
	// (the platform can then announce the change in the user's session); not
	// when a call found nothing to change.
	OnEnvChanged func(uid uint32)

	// applyMu serializes Apply (file and environment work, slow); mu
	// guards the maps, which the relay reads per chunk.
	applyMu sync.Mutex
	mu      sync.Mutex
	on      map[uint32]*user
	// envPending: users whose session variables could not be set or
	// cleared (for example their profile is not loaded); RetryEnv tries
	// again.
	envPending map[uint32]bool
}

type user struct {
	path string
	col  *keylog.Collector
	in   chan endpointwire.TLSChunkFrame
	stop chan struct{}
	done chan struct{}

	// ends are end frames the full queue refused.
	// Without them the collector keeps the connection, and its recording
	// slot, until the idle sweep: 30 minutes for one that decrypts, and a
	// user whose 64 slots wait so records nothing new. requeueEnds puts
	// them back on each tick.
	endsMu sync.Mutex
	ends   []endpointwire.TLSChunkFrame
}

// keepEnd keeps an end frame the queue refused; false when the list is
// full (the sweep then ends the connection, as before).
func (ku *user) keepEnd(f endpointwire.TLSChunkFrame) bool {
	ku.endsMu.Lock()
	defer ku.endsMu.Unlock()
	if len(ku.ends) >= maxPendingEnds {
		return false
	}
	ku.ends = append(ku.ends, f)
	return true
}

// requeueEnds puts the kept end frames back into the queue, as far as it
// has room, without blocking (the collector's goroutine calls it, and it
// reads the queue). The order holds: an end frame is its connection's
// last, and its other frames are already in the queue.
func (ku *user) requeueEnds() {
	ku.endsMu.Lock()
	defer ku.endsMu.Unlock()
	n := 0
	for _, f := range ku.ends {
		select {
		case ku.in <- f:
			n++
			continue
		default:
		}
		break
	}
	ku.ends = append(ku.ends[:0], ku.ends[n:]...)
}

// New returns a Controller.
func New(users *host.Users, files Files) *Controller {
	return &Controller{users: users, files: files, on: map[uint32]*user{}, envPending: map[uint32]bool{}}
}

// StartAll applies the switch of every user with a store folder in base
// (at start: the collectors of users who turned it on, and the cleanup of
// leftovers).
func (k *Controller) StartAll(base string, inScope func(uint32) bool) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		uid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || !e.IsDir() || !inScope(uint32(uid)) {
			continue
		}
		k.Apply(uint32(uid))
	}
}

// Apply brings uid's key log in line with the user's setting.
func (k *Controller) Apply(uid uint32) {
	// The setting is read under the lock: a quick on/off must end off.
	k.applyMu.Lock()
	defer k.applyMu.Unlock()
	u := k.users.Get(uid)
	if u == nil {
		return
	}
	want := u.Store.Settings().KeylogCapture
	k.mu.Lock()
	cur := k.on[uid]
	k.mu.Unlock()
	switch {
	case want && cur == nil:
		path, err := k.files.Ensure(uid)
		if err != nil {
			logx.Logf(logx.Core, "key log uid %d: %v", uid, err)
			return
		}
		col := keylog.NewCollector(path, func(f endpointwire.HTTPTxnFrame) { u.Writer.HTTP(f) },
			func(e audit.Event) { u.Writer.Audit(e) })
		col.Open = func() (*os.File, error) { return k.files.Open(uid) }
		col.Gone = func(connID string) {
			if s := k.slots.Load(); s != nil {
				s.RecordingGone(connID)
			}
		}
		ku := &user{
			path: path, col: col, in: make(chan endpointwire.TLSChunkFrame, queue),
			stop: make(chan struct{}), done: make(chan struct{}),
		}
		go ku.run()
		k.mu.Lock()
		k.on[uid] = ku
		k.mu.Unlock()
		k.env(uid, true, path)
		logx.Logf(logx.Core, "key log uid %d: on (%s)", uid, path)
	case want:
		k.mu.Lock()
		pending := k.envPending[uid]
		k.mu.Unlock()
		if pending {
			k.env(uid, true, cur.path)
		}
	case !want:
		if cur != nil {
			k.mu.Lock()
			delete(k.on, uid)
			k.mu.Unlock()
			cur.close()
			// The collector is gone with every connection it held, and
			// the frames still queued for it: their slots are free.
			if s := k.slots.Load(); s != nil {
				s.RecordingsGone(uid)
			}
			logx.Logf(logx.Core, "key log uid %d: off", uid)
		}
		// Also at start: a leftover from a crash or an older run goes.
		k.env(uid, false, "")
		if err := k.files.Remove(uid); err != nil {
			logx.Logf(logx.Core, "key log uid %d: %v", uid, err)
		}
	}
}

// env sets or clears uid's session variables; a failure is retried by
// RetryEnv.
func (k *Controller) env(uid uint32, on bool, path string) {
	var (
		changed bool
		err     error
	)
	if on {
		changed, err = k.files.SetEnv(uid, path)
	} else {
		changed, err = k.files.ClearEnv(uid)
	}
	k.mu.Lock()
	wasPending := k.envPending[uid]
	if err != nil {
		k.envPending[uid] = true
	} else {
		delete(k.envPending, uid)
	}
	k.mu.Unlock()
	if err != nil {
		if !wasPending {
			logx.Logf(logx.Core, "key log uid %d: session variables: %v", uid, err)
		}
		return
	}
	if changed && k.OnEnvChanged != nil {
		k.OnEnvChanged(uid)
	}
}

// RetryEnv applies again the users whose session variables could not be
// changed.
func (k *Controller) RetryEnv() {
	k.mu.Lock()
	var uids []uint32
	for uid := range k.envPending {
		uids = append(uids, uid)
	}
	k.mu.Unlock()
	for _, uid := range uids {
		k.Apply(uid)
	}
}

// RunRetry calls RetryEnv every interval until ctx ends.
func (k *Controller) RunRetry(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			k.RetryEnv()
		}
	}
}

// Recording reports whether uid's key log is on (netcap records then).
func (k *Controller) Recording(uid uint32) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.on[uid] != nil
}

// Sink queues one recorded chunk for uid's collector; false when the queue
// is full or the key log is off (netcap then stops recording that flow).
func (k *Controller) Sink(uid uint32, f endpointwire.TLSChunkFrame) bool {
	k.mu.Lock()
	ku := k.on[uid]
	k.mu.Unlock()
	if ku == nil {
		return false
	}
	select {
	case ku.in <- f:
		return true
	default:
		if f.End { // kept for the next tick
			return ku.keepEnd(f)
		}
		return false
	}
}

// NetcapSource is the recording switch and sink for netcap.
func (k *Controller) NetcapSource() netcap.LocalKeylog {
	return netcap.LocalKeylog{On: k.Recording, Sink: k.Sink}
}

// Connect makes c record into the collectors, and the collectors free c's
// recording slots. Both go together: without the second, a user's slots
// are never freed once the collector took a frame (F6).
func (k *Controller) Connect(c *netcap.Capture) {
	k.SetSlots(c)
	c.SetLocalKeylog(k.NetcapSource())
}

// SetSlots sets the recorder the collectors report gone connections to.
func (k *Controller) SetSlots(s Slots) { k.slots.Store(&slotsRef{s}) }

// Close stops the collectors. Each reads (and so empties) the key file a
// last time; keys written while the service is down stay in the file until
// it starts again (the session variables stay set).
func (k *Controller) Close() {
	k.applyMu.Lock()
	defer k.applyMu.Unlock()
	k.mu.Lock()
	on := k.on
	k.on = map[uint32]*user{}
	k.mu.Unlock()
	for _, ku := range on {
		ku.close()
	}
}

func (ku *user) run() {
	defer close(ku.done)
	t := time.NewTicker(Interval)
	defer t.Stop()
	for {
		select {
		case <-ku.stop:
			ku.safe("", ku.col.ReadKeys)
			ku.col.Close()
			return
		case f := <-ku.in:
			ku.safe(f.ConnID, func() { ku.col.Ingest(f) })
		case <-t.C:
			ku.requeueEnds()
			ku.safe("", ku.col.ReadKeys)
			ku.safe("", ku.col.Sweep)
		}
	}
}

// safe runs one collector step. The collector parses TLS records and HTTP
// that a monitored process or a server chooses, and the key file the user
// writes: a panic there drops that connection (connID, when the step was
// one of its frames), not the collector or the service. The collector's lock is released by its own defers.
func (ku *user) safe(connID string, step func()) {
	if p, stack := ku.col.Safe(connID, step); p != nil {
		panics.LogStack("key log "+ku.path, "step skipped", p, stack)
	}
}

// closeWait bounds the wait for a collector to stop. A read of the key
// file can block for as long as the user wants (for example a lock on it
// that is never released), and close runs under the
// apply lock of every user: past it the collector stops on its own once
// the read returns.
var closeWait = 10 * time.Second

func (ku *user) close() {
	close(ku.stop)
	select {
	case <-ku.done:
	case <-time.After(closeWait):
		logx.Logf(logx.Core, "key log %s: collector still busy reading the key file; it stops when the read returns", ku.path)
	}
}
