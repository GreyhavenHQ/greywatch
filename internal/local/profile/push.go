package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
)

// Push is what the host app sends to an extension for one user: the user's uid and home, and the local layer file (null = no file,
// defaults only). The extension runs as root and cannot read the user's
// container, so the host, which runs as the user, pushes it.
type Push struct {
	UID  uint32          `json:"uid"`
	Home string          `json:"home"`
	File json.RawMessage `json:"file,omitempty"`
	// LearnedBypass is the host's persisted learned MITM bypass.
	LearnedBypass []bypass.Entry `json:"learned_bypass,omitempty"`
	// LayerDir is the folder of the layer file (Options.LayerDir): the
	// host app's state folder, which the user's programs can write.
	// HostApp is the host app's identity (team id and signing id), which
	// the built-in rule lets change it.
	LayerDir string             `json:"layer_dir,omitempty"`
	HostApp  []engine.MatchRule `json:"host_app,omitempty"`
}

// ParsePush decodes and compiles a push.
func ParsePush(data []byte) (uid uint32, l *Layer, err error) {
	if len(data) > MaxFileBytes+4096 {
		return 0, nil, fmt.Errorf("profile: push is %d bytes", len(data))
	}
	var p Push
	if err := json.Unmarshal(data, &p); err != nil {
		return 0, nil, fmt.Errorf("profile: push: %w", err)
	}
	var f *File
	if len(p.File) > 0 && string(p.File) != "null" {
		if f, err = Parse(p.File); err != nil {
			return 0, nil, err
		}
	}
	if p.LayerDir != "" && (!strings.HasPrefix(p.LayerDir, "/") || path.Clean(p.LayerDir) != p.LayerDir || p.LayerDir == "/") {
		return 0, nil, fmt.Errorf("profile: push: layer_dir %q must be a clean absolute folder", p.LayerDir)
	}
	if err := checkRules("host_app", p.HostApp); err != nil {
		return 0, nil, fmt.Errorf("profile: push: %w", err)
	}
	if l, err = Compile(f, Options{Home: p.Home, LayerDir: p.LayerDir, HostApp: p.HostApp}); err != nil {
		return 0, nil, err
	}
	l.learned = p.LearnedBypass
	return p.UID, l, nil
}

// Layers holds one compiled layer per uid, for the extensions (an ES client
// and a transparent proxy are system-wide). A uid with no layer has no local
// capture: its host app is not running, so nothing would write the store.
type Layers struct {
	mu sync.RWMutex
	m  map[uint32]*Layer
}

// Set installs the layer for uid.
func (ls *Layers) Set(uid uint32, l *Layer) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.m == nil {
		ls.m = map[uint32]*Layer{}
	}
	ls.m[uid] = l
}

// Get returns the layer for uid, or nil.
func (ls *Layers) Get(uid uint32) *Layer {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	return ls.m[uid]
}

// Apply parses a push and installs it. On error the previous layer for that
// uid stays.
func (ls *Layers) Apply(data []byte) (uid uint32, err error) {
	uid, l, err := ParsePush(data)
	if err != nil {
		return 0, err
	}
	ls.Set(uid, l)
	return uid, nil
}

// AnyFsEnforcing reports whether any user's layer enforces fs rules.
func (ls *Layers) AnyFsEnforcing() bool {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	for _, l := range ls.m {
		if l != nil && l.AnyFsEnforcing() {
			return true
		}
	}
	return false
}

// AnyAllFsEnforcing reports whether any user's all-programs chain can
// block: the all-programs AUTH client must run.
func (ls *Layers) AnyAllFsEnforcing() bool {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	for _, l := range ls.m {
		if l != nil && l.AllFsEnforcing() {
			return true
		}
	}
	return false
}

// AllFsBlockPrefixes returns the union of every layer's all-programs Block
// prefixes (sorted, none under another), for the kernel path filter of
// one client for all users.
func (ls *Layers) AllFsBlockPrefixes() []string {
	ls.mu.RLock()
	var ps []string
	for _, l := range ls.m {
		if l != nil {
			ps = append(ps, l.allPrefixes...)
		}
	}
	ls.mu.RUnlock()
	sort.Strings(ps)
	var out []string
	for _, p := range ps {
		if n := len(out); n > 0 && (p == out[n-1] || strings.HasPrefix(p, out[n-1]+"/")) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// AnyWantsReads reports whether any user's layer wants read-only opens.
func (ls *Layers) AnyWantsReads() bool {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	for _, l := range ls.m {
		if l != nil && l.WantsReads() {
			return true
		}
	}
	return false
}

// SensitivePaths returns the union of every layer's sensitive prefixes, for
// the kernel-filtered sensitive-read client (one client for all users).
func (ls *Layers) SensitivePaths() []string {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	for _, l := range ls.m {
		if l == nil {
			continue
		}
		for _, p := range l.sensitive {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ErrNoLayer is returned by helpers when uid has no layer.
var ErrNoLayer = errors.New("profile: no local layer for uid")

// Tag builds the frame tag for a process the local layer captured.
func Tag(profileID string, id engine.Identity) *endpointwire.LocalTag {
	exe := id.SigningID
	if exe == "" {
		exe = id.Path
	}
	return &endpointwire.LocalTag{Profile: profileID, Exe: exe, ExePath: id.Path, TeamID: id.TeamID}
}
