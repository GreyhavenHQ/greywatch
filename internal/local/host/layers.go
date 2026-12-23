package host

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// noHome stands in for a home folder the passwd database does not know.
const noHome = "/nonexistent/greywatch-no-home"

// LayerFile is a uid's local-layer file, in its folder: written only through
// the local API (profiles.put), never in the user's home (the host writes it
// as root).
const LayerFile = "local-layer.json"

// Layers compiles each uid's local layer on first use:
// its file, or the default profile when there is none. A uid out of scope
// has no layer, so nothing of it is captured locally.
type Layers struct {
	BaseDir string
	InScope func(uid uint32) bool
	// Home returns uid's home folder ("~/" in profiles); default: the
	// passwd database.
	Home func(uid uint32) (string, error)
	// OnError receives compile errors (the previous layer, or the default
	// profile, stays).
	OnError func(uid uint32, err error)
	// Compile adds platform options; Home is set from the Home func.
	Compile profile.Options

	mu       sync.Mutex
	m        map[uint32]*profile.Layer
	onChange func()
}

// SetOnChange sets a callback run after a uid's layer is compiled or
// reloaded (outside the lock), e.g. to re-check the fs subscriptions.
func (ls *Layers) SetOnChange(fn func()) {
	ls.mu.Lock()
	ls.onChange = fn
	ls.mu.Unlock()
}

// AnyWantsReads reports whether a compiled layer reports read-only opens
// (the fs monitor subscribes to opens only then).
func (ls *Layers) AnyWantsReads() bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for _, l := range ls.m {
		if l.WantsReads() {
			return true
		}
	}
	return false
}

// AnyFsEnforcing reports whether a compiled layer has a program whose file
// rules are in Block.
func (ls *Layers) AnyFsEnforcing() bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for _, l := range ls.m {
		if l != nil && l.AnyFsEnforcing() {
			return true
		}
	}
	return false
}

// AllFsBlockPrefixes is the union of the layers' all-programs Block
// prefixes (profile.Layer.AllFsBlockPrefixes), sorted, for a kernel path
// filter. Only layers already compiled: Get compiles a user's on first use
// and calls SetOnChange's function.
func (ls *Layers) AllFsBlockPrefixes() []string {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, l := range ls.m {
		if l == nil {
			continue
		}
		for _, p := range l.AllFsBlockPrefixes() {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (ls *Layers) changed() {
	ls.mu.Lock()
	fn := ls.onChange
	ls.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// UIDs returns the uids whose layer is compiled (a uid's layer is compiled
// at its first use; SetOnChange's callback runs after each new one).
func (ls *Layers) UIDs() []uint32 {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	out := make([]uint32, 0, len(ls.m))
	for uid, l := range ls.m {
		if l != nil {
			out = append(out, uid)
		}
	}
	slices.Sort(out)
	return out
}

// LayerPath is uid's local-layer file.
func (ls *Layers) LayerPath(uid uint32) string {
	return filepath.Join(ls.BaseDir, strconv.FormatUint(uint64(uid), 10), LayerFile)
}

// Get returns uid's layer, compiling it on first use; nil out of scope.
func (ls *Layers) Get(uid uint32) *profile.Layer {
	if ls.InScope != nil && !ls.InScope(uid) {
		return nil
	}
	ls.mu.Lock()
	if l := ls.m[uid]; l != nil {
		ls.mu.Unlock()
		return l
	}
	l := ls.compile(uid, nil)
	if ls.m == nil {
		ls.m = map[uint32]*profile.Layer{}
	}
	ls.m[uid] = l
	ls.mu.Unlock()
	ls.changed()
	return l
}

// Reload compiles uid's layer again (after profiles.put).
func (ls *Layers) Reload(uid uint32) {
	if ls.InScope != nil && !ls.InScope(uid) {
		return
	}
	ls.mu.Lock()
	if ls.m == nil {
		ls.m = map[uint32]*profile.Layer{}
	}
	ls.m[uid] = ls.compile(uid, ls.m[uid])
	ls.mu.Unlock()
	ls.changed()
}

// compile builds uid's layer; on an error it keeps prev, or falls back to
// the default profile, so a bad file never turns local capture off.
func (ls *Layers) compile(uid uint32, prev *profile.Layer) *profile.Layer {
	home, err := ls.home(uid)
	if err != nil || home == "" {
		if err != nil {
			ls.report(uid, fmt.Errorf("home: %w", err))
		}
		// "~/" must expand to something; this matches no real path, so the
		// default profile still applies and nothing outside it is selected.
		home = noHome
	}
	var f *profile.File
	data, err := os.ReadFile(ls.LayerPath(uid)) //nolint:gosec // the host's own file
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		ls.report(uid, err)
		if prev != nil {
			return prev
		}
	default:
		if f, err = profile.Parse(data); err != nil {
			ls.report(uid, err)
			if prev != nil {
				return prev // a bad file must not drop the user's profiles
			}
			f = nil
		}
	}
	opt := ls.Compile
	opt.Home = home
	l, err := profile.Compile(f, opt)
	if err == nil {
		return l
	}
	ls.report(uid, err)
	if prev != nil {
		return prev
	}
	l, _ = profile.Compile(nil, opt)
	return l
}

func (ls *Layers) home(uid uint32) (string, error) {
	if ls.Home != nil {
		return ls.Home(uid)
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

func (ls *Layers) report(uid uint32, err error) {
	if ls.OnError != nil {
		ls.OnError(uid, err)
	}
}
