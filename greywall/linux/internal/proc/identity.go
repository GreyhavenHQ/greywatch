package proc

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"golang.org/x/sys/unix"
)

// Resolver turns a pid into a validated engine.Identity. It caches the
// executable hash by inode identity (a rebuilt binary at the same path gets a
// new inode/mtime and so a fresh hash) and, optionally, the owning package.
type Resolver struct {
	// PackageIdentity enables the distro-package lookup for SigningID.
	PackageIdentity bool
	// Installed, set before use and read-only after, lists paths that must
	// name this host's own file: Greywatch's installed programs
	// (writer.InstalledPaths). A process in another mount namespace (a
	// container, an unprivileged user namespace) reports the paths of its
	// namespace: /proc/<pid>/exe reads /usr/bin/greywatch-app for any file
	// placed there. Such a path whose running image is
	// not the file at the path here gets NotInstalledSuffix, so it does not
	// pass for the installed program (in the self filter or in rules).
	Installed map[string]bool

	hashMu  sync.Mutex
	hashes  map[hashKey]string
	hashing map[hashKey]chan struct{}

	pkg *pkgCache
}

// NotInstalledSuffix marks an Installed path whose running image is not the
// installed file (Resolver.Installed).
const NotInstalledSuffix = " (not the installed file)"

// hostPath is path, marked with NotInstalledSuffix when it is an Installed
// path and image (the running file) is not the file at path in this mount
// namespace. One stat, and only for those paths.
func (r *Resolver) hostPath(path string, image unix.Stat_t) string {
	if r == nil || !r.Installed[path] {
		return path
	}
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil || st.Dev != image.Dev || st.Ino != image.Ino {
		return path + NotInstalledSuffix
	}
	return path
}

// HostPath is hostPath for pid's running image (/proc/<pid>/exe), for a
// path read without the resolver (the process tap's exec hook).
func (r *Resolver) HostPath(pid int, path string) string {
	if r == nil || !r.Installed[path] {
		return path
	}
	var image unix.Stat_t
	if unix.Stat(filepath.Join(Root, strconv.Itoa(pid), "exe"), &image) != nil {
		return path + NotInstalledSuffix
	}
	return r.hostPath(path, image)
}

// NewResolver returns a Resolver with an empty cache.
func NewResolver(packageIdentity bool) *Resolver {
	return &Resolver{PackageIdentity: packageIdentity, hashes: map[hashKey]string{}, hashing: map[hashKey]chan struct{}{}, pkg: newPkgCache()}
}

type hashKey struct {
	dev, ino uint64
	size     int64
	mtime    int64
	ctime    int64
}

// Resolve returns the identity of pid. valid is false when the image can't be
// opened or hashed (the process is gone, or its executable is unreadable); the
// caller must not trust a profile that isn't valid, matching the macOS
// SecCodeCheckValidity gate. The returned identity is still populated as far
// as possible so ancestry can proceed.
func (r *Resolver) Resolve(pid int) (id engine.Identity, valid bool) {
	path, _, err := Exe(pid)
	if err != nil {
		return engine.Identity{}, false
	}
	id.Path = path

	// Open the image through /proc/<pid>/exe so a replaced-on-disk binary hashes
	// as what is actually running, not whatever now sits at the path.
	sum, image, ok := r.hashFile(filepath.Join(Root, strconv.Itoa(pid), "exe"))
	if !ok {
		id.Path = r.HostPath(pid, path)
		return id, false
	}
	id.Path = r.hostPath(path, image)
	id.CDHash = sum
	if r.PackageIdentity {
		id.SigningID = r.pkg.lookup(path, image)
	}
	if IsKnownInterpreter(path) {
		argv := Cmdline(pid)
		if len(argv) > 0 {
			// Select the parser using the executable, not the argv[0] label.
			argv[0] = path
			id.Script = scriptPath(pid, ScriptFromArgv(argv))
		}
	}
	return id, true
}

// ResolvePath identifies an executable by path — used at exec time, when the
// kernel reports the image about to run but /proc/<pid>/exe still shows the
// previous one (and the process may be gone before it does). No Script: argv
// isn't the new program's yet; a later /proc re-evaluation adds it when the
// process lives long enough.
func (r *Resolver) ResolvePath(path string) (id engine.Identity, valid bool) {
	return r.ResolveFile(path, path)
}

// ResolveFile hashes the exact opened image while retaining its kernel-reported
// path for policy matching and package lookup. The filesystem exec gate uses a
// fanotify event fd, avoiding a path replacement between attribution and exec.
func (r *Resolver) ResolveFile(path, imagePath string) (id engine.Identity, valid bool) {
	id.Path = path
	sum, image, ok := r.hashFile(imagePath)
	if !ok {
		if r.Installed[path] {
			id.Path = path + NotInstalledSuffix // unverifiable
		}
		return id, false
	}
	id.Path = r.hostPath(path, image)
	id.CDHash = sum
	if r.PackageIdentity {
		id.SigningID = r.pkg.lookup(path, image)
	}
	return id, true
}

// ResolveUnhashed identifies an executable too large to hash by its path and
// package ownership only; hash rules cannot match it.
func (r *Resolver) ResolveUnhashed(path, imagePath string) engine.Identity {
	id := engine.Identity{Path: path}
	if !r.PackageIdentity && !r.Installed[path] {
		return id
	}
	var st unix.Stat_t
	if unix.Stat(imagePath, &st) != nil {
		if r.Installed[path] {
			id.Path = path + NotInstalledSuffix // unverifiable
		}
		return id
	}
	id.Path = r.hostPath(path, st)
	if r.PackageIdentity {
		id.SigningID = r.pkg.lookup(path, st)
	}
	return id
}

// hashFile returns the cached SHA-256 of the regular file at path.
func (r *Resolver) hashFile(path string) (string, unix.Stat_t, bool) {
	f, err := os.Open(path) //nolint:gosec // procfs or kernel-reported path
	if err != nil {
		return "", unix.Stat_t{}, false
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", unix.Stat_t{}, false
	}
	key := hashKey{
		dev: uint64(st.Dev), ino: uint64(st.Ino), size: st.Size, //nolint:unconvert // widths differ per GOOS
		mtime: st.Mtim.Sec*1e9 + st.Mtim.Nsec,
		ctime: st.Ctim.Sec*1e9 + st.Ctim.Nsec,
	}
	r.hashMu.Lock()
	if pending := r.hashing[key]; pending != nil {
		r.hashMu.Unlock()
		<-pending
		r.hashMu.Lock()
		sum, ok := r.hashes[key]
		r.hashMu.Unlock()
		return sum, st, ok
	}
	if sum, hit := r.hashes[key]; hit {
		r.hashMu.Unlock()
		return sum, st, true
	}
	pending := make(chan struct{})
	r.hashing[key] = pending
	r.hashMu.Unlock()
	defer func() {
		r.hashMu.Lock()
		delete(r.hashing, key)
		close(pending)
		r.hashMu.Unlock()
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", unix.Stat_t{}, false
	}
	sum := hex.EncodeToString(h.Sum(nil))
	r.hashMu.Lock()
	r.hashes[key] = sum
	r.hashMu.Unlock()
	return sum, st, true
}

// knownInterpreters are executable basenames of interpreters that host tools
// via a script argument (gemini→node, aider→python, …). Matching on the exe
// basename keeps this stable across /usr/bin, /usr/local/bin, pyenv, nvm, nix.
var knownInterpreters = map[string]struct{}{
	"node": {}, "nodejs": {}, "python": {}, "ruby": {}, "deno": {}, "bun": {}, "perl": {},
}

// IsKnownInterpreter reports whether path's basename is a known interpreter.
// "python3", "python3.12" count as python.
func IsKnownInterpreter(path string) bool {
	base := filepath.Base(path)
	if _, ok := knownInterpreters[base]; ok {
		return true
	}
	if strings.HasPrefix(base, "python") {
		rest := strings.TrimPrefix(base, "python")
		if rest == "" {
			return true
		}
		for _, c := range rest {
			if (c < '0' || c > '9') && c != '.' {
				return false
			}
		}
		return true
	}
	return false
}
