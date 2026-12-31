// Package host keeps one local store per user for a host process that serves
// several users (greywatchd on Linux, root, all users).
//
// Each uid gets a folder under the base folder
// (/var/lib/greywatch/users/<uid>/, root-owned, 0700) holding its store, its
// sealing key and its writer. The store opens on the first frame of that uid.
// Content is sealed to the uid's box key; the private half is a 0600 file in
// the same folder that only the unlock (polkit) loads into memory.
package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

// Options configures Users.
type Options struct {
	// BaseDir holds one folder per uid; required.
	BaseDir string
	// InScope decides which uids get a store; nil = all.
	InScope func(uid uint32) bool
	// OnError receives open and write errors.
	OnError func(uid uint32, err error)
	// OnFlush is called after a uid's writer stored a batch (the local
	// API's live stream). It must not block.
	OnFlush func(uid uint32, rows int)
	// Writer options for every uid (OnError and OnFlush are set here).
	Writer writer.Options
}

// User is one uid's open store.
type User struct {
	UID    uint32
	Dir    string
	Store  *store.Store
	Writer *writer.Writer
	// Key seals this uid's content; Unlock with PrivateKey to open it.
	Key *seal.BoxKey
	// Learned is the uid's learned MITM bypass, loaded from
	// LearnedFile at open; Learn persists a new entry.
	Learned *bypass.Learned
	cancel  context.CancelFunc
	done    chan struct{}
	learnMu sync.Mutex
}

// LearnedFile is the persisted learned MITM bypass in a uid's folder (0600),
// as the macOS host's learned-bypass.json.
const LearnedFile = "learned-bypass.json"

// LearnedEntries returns the persisted, unexpired learned bypass (the local
// API's bypass.list).
func (u *User) LearnedEntries() []bypass.Entry {
	u.learnMu.Lock()
	defer u.learnMu.Unlock()
	return bypass.Merge(nil, u.readLearned(), time.Now())
}

// Learn persists a newly learned entry, or an entry's state after a failed
// retry, so a daemon restart keeps it.
func (u *User) Learn(e bypass.Entry) error {
	if e.Exe == "" || e.Host == "" {
		return nil
	}
	u.learnMu.Lock()
	defer u.learnMu.Unlock()
	out, err := json.Marshal(bypass.Merge(u.readLearned(), []bypass.Entry{e}, time.Now()))
	if err != nil {
		return err
	}
	p := filepath.Join(u.Dir, LearnedFile)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Forget removes the entry of (exe, host) from the persisted learned
// bypass: a retry showed at at (unix ms) that the program accepts
// interception again. An entry learned at or after at is a new one and
// stays (the call can come after it was stored).
func (u *User) Forget(exe, host string, at int64) error {
	u.learnMu.Lock()
	defer u.learnMu.Unlock()
	out, err := json.Marshal(bypass.Merge(bypass.Without(u.readLearned(), exe, host, at), nil, time.Now()))
	if err != nil {
		return err
	}
	p := filepath.Join(u.Dir, LearnedFile)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (u *User) readLearned() []bypass.Entry {
	var have []bypass.Entry
	if b, err := os.ReadFile(filepath.Join(u.Dir, LearnedFile)); err == nil { //nolint:gosec // the uid's own file
		_ = json.Unmarshal(b, &have)
	}
	return have
}

// KeyFile is the private half of a uid's box key, in its folder (0600).
const KeyFile = "box.key"

// PrivateKey reads the uid's private box key (for the unlock).
func (u *User) PrivateKey() ([]byte, error) {
	return os.ReadFile(filepath.Join(u.Dir, KeyFile)) //nolint:gosec // the host's own key file
}

// Users opens and holds the per-uid stores.
type Users struct {
	opt    Options
	mu     sync.Mutex
	users  map[uint32]*User
	failed map[uint32]time.Time // last failed open, to retry slowly
	closed bool
}

// retryAfter spaces out open attempts for a uid whose store failed to open.
const retryAfter = time.Minute

// New makes the per-uid store set. Nothing opens until a uid is used.
func New(opt Options) (*Users, error) {
	if opt.BaseDir == "" {
		return nil, errors.New("host: BaseDir is required")
	}
	if err := os.MkdirAll(opt.BaseDir, 0o700); err != nil {
		return nil, err
	}
	return &Users{opt: opt, users: map[uint32]*User{}, failed: map[uint32]time.Time{}}, nil
}

// Get returns uid's store, opening it on first use. nil when the uid is out
// of scope, the set is closed, or the store does not open (reported once a
// minute through OnError).
func (us *Users) Get(uid uint32) *User {
	if us.opt.InScope != nil && !us.opt.InScope(uid) {
		return nil
	}
	us.mu.Lock()
	defer us.mu.Unlock()
	if us.closed {
		return nil
	}
	if u := us.users[uid]; u != nil {
		return u
	}
	if t, ok := us.failed[uid]; ok && time.Since(t) < retryAfter {
		return nil
	}
	u, err := us.open(uid)
	if err != nil {
		us.failed[uid] = time.Now()
		if us.opt.OnError != nil {
			us.opt.OnError(uid, err)
		}
		return nil
	}
	delete(us.failed, uid)
	us.users[uid] = u
	return u
}

// Opened returns the uids with an open store.
func (us *Users) Opened() []uint32 {
	us.mu.Lock()
	defer us.mu.Unlock()
	out := make([]uint32, 0, len(us.users))
	for uid := range us.users {
		out = append(out, uid)
	}
	return out
}

func (us *Users) open(uid uint32) (*User, error) {
	dir := filepath.Join(us.opt.BaseDir, strconv.FormatUint(uint64(uid), 10))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	pub, err := loadOrCreateBoxKey(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, fmt.Errorf("box key: %w", err)
	}
	key, err := seal.NewBoxKey(pub)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(dir, store.Options{Keys: seal.NewKeyring(key)})
	if err != nil {
		return nil, err
	}
	wo := us.opt.Writer
	wo.OnError = func(err error) {
		if us.opt.OnError != nil {
			us.opt.OnError(uid, err)
		}
	}
	wo.OnFlush = func(rows int) {
		if us.opt.OnFlush != nil {
			us.opt.OnFlush(uid, rows)
		}
	}
	w, err := writer.New(st, wo)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	u := &User{UID: uid, Dir: dir, Store: st, Writer: w, Key: key, Learned: &bypass.Learned{RetryHost: profile.IsAIHost}, cancel: cancel, done: done}
	u.Learned.Load(u.readLearned(), time.Now())
	return u, nil
}

// loadOrCreateBoxKey returns the public half of the box key in path,
// creating the pair (private half 0600) when the file does not exist.
func loadOrCreateBoxKey(path string) ([]byte, error) {
	priv, err := os.ReadFile(path) //nolint:gosec // the host's own key file
	if errors.Is(err, os.ErrNotExist) {
		var pub []byte
		priv, pub, err = seal.GenerateBox()
		if err != nil {
			return nil, err
		}
		// Never a partial key after a crash (the store would not open
		// again), and never over an existing key.
		if err := writeDurable(path, priv, false); err != nil {
			return nil, err
		}
		return pub, nil
	}
	if err != nil {
		return nil, err
	}
	return seal.PublicOf(priv)
}

// writeDurable writes data (0600) to path so that a crash leaves the old
// state or the whole new file, never a partial one: a temp file, fsync,
// rename (replace) or hard link (no replace: an existing path is kept and
// the call fails), then the folder is synced.
func writeDurable(path string, data []byte, replace bool) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // the host's own state file
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if replace {
			err = os.Rename(tmp, path)
		} else {
			err = os.Link(tmp, path)
		}
	}
	_ = os.Remove(tmp)
	if err != nil {
		return err
	}
	return syncDir(path)
}

// syncDir makes the rename or link of path durable.
func syncDir(path string) error {
	name, flag := filepath.Dir(path), os.O_RDONLY
	d, err := os.OpenFile(name, flag, 0) //nolint:gosec // the host's own state folder
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// Close flushes and closes every open store. Get returns nil afterwards.
func (us *Users) Close() {
	us.mu.Lock()
	users := us.users
	us.users, us.closed = map[uint32]*User{}, true
	us.mu.Unlock()
	for _, u := range users {
		u.cancel()
		<-u.done
		u.Writer.Close()
		_ = u.Store.Close()
	}
}

// --- scope -------------------------------------------------------------

// DefaultUIDMin and DefaultUIDMax are UID_MIN and UID_MAX when
// /etc/login.defs does not say (shadow-utils defaults).
const (
	DefaultUIDMin = 1000
	DefaultUIDMax = 60000
)

// nobody is the overflow uid; never a human user.
const nobody = 65534

// HumanUsers returns the scope of human users: uidMin <= uid <= uidMax, except
// nobody. The upper bound keeps out what is not a login account: subuids of
// user namespaces (100000 and up, which any user can take on with
// newuidmap), systemd dynamic users (61184 and up) and the
// display manager's greeter (60578).
func HumanUsers(uidMin, uidMax uint32) func(uint32) bool {
	return func(uid uint32) bool { return uid >= uidMin && uid <= uidMax && uid != nobody }
}

// ParseUIDRange reads UID_MIN and UID_MAX from a login.defs, with the
// defaults for a missing or bad value.
func ParseUIDRange(r io.Reader) (uidMin, uidMax uint32) {
	uidMin, uidMax = DefaultUIDMin, DefaultUIDMax
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil || n == 0 {
			continue
		}
		switch f[0] {
		case "UID_MIN":
			uidMin = uint32(n)
		case "UID_MAX":
			uidMax = uint32(n)
		}
	}
	return uidMin, uidMax
}
