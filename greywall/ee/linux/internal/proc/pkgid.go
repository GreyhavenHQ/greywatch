package proc

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
)

// pkgCache resolves the distro package owning an executable path. The query
// tools (dpkg-query, rpm) cost tens of milliseconds, so results — including
// misses — are cached per path for the daemon's lifetime; identity resolution
// already runs off the relay path under a semaphore, so a synchronous lookup on
// first sight is acceptable.
type pkgCache struct {
	mu     sync.Mutex
	byPath map[string]string
	dpkg   bool
	rpm    bool
}

func newPkgCache() *pkgCache {
	c := &pkgCache{byPath: map[string]string{}}
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		if _, err := exec.LookPath("dpkg-query"); err == nil {
			c.dpkg = true
		}
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		if _, err := os.Stat("/var/lib/rpm"); err == nil {
			c.rpm = true
		}
	}
	return c
}

// lookup reports host package ownership only when the hashed executable is
// the same file as the host path, and that path is controlled by root. Package
// ownership is still metadata, not a publisher signature or content check.
func (c *pkgCache) lookup(path string, image unix.Stat_t) string {
	path = packagePath(path, image)
	if path == "" {
		return ""
	}
	c.mu.Lock()
	if v, ok := c.byPath[path]; ok {
		c.mu.Unlock()
		return v
	}
	c.mu.Unlock()

	v := PackageFromPath(path)
	if v == "" {
		v = c.query(path)
	}

	c.mu.Lock()
	c.byPath[path] = v
	c.mu.Unlock()
	return v
}

// packagePath validates the file before even a cached package label is used.
// Namespace equality is not required: systemd services and Snaps routinely use
// different mount namespaces while sharing their executable with the host.
func packagePath(path string, image unix.Stat_t) string {
	if !filepath.IsAbs(path) || image.Uid != 0 || image.Mode&0o022 != 0 {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	var host unix.Stat_t
	if err := unix.Stat(resolved, &host); err != nil || host.Mode&unix.S_IFMT != unix.S_IFREG ||
		host.Dev != image.Dev || host.Ino != image.Ino || host.Uid != 0 || host.Mode&0o022 != 0 {
		return ""
	}
	// A root-owned file in a user-writable directory is not a stable host
	// package path. Check canonical parents, including the install prefix.
	for dir := filepath.Dir(resolved); ; dir = filepath.Dir(dir) {
		var st unix.Stat_t
		if err := unix.Stat(dir, &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
			return ""
		}
		if dir == "/" {
			break
		}
	}
	return resolved
}

// PackageFromPath recognizes system install locations. It supplies a candidate
// label only; lookup must validate the executable and its host path first.
// User Flatpak installs and AppImage mount names are not signing identities.
func PackageFromPath(path string) string {
	switch {
	case strings.HasPrefix(path, "/snap/"):
		if name := segment(path, 1); name != "" {
			return "snap:" + name
		}
	case strings.HasPrefix(path, "/var/lib/flatpak/app/"):
		if id := segment(path, 4); id != "" {
			return "flatpak:" + id
		}
	case strings.HasPrefix(path, "/nix/store/"):
		// /nix/store/<32-char hash>-<name>-<version>/bin/x
		if dir := segment(path, 2); len(dir) > 33 && dir[32] == '-' {
			return "nix:" + stripVersion(dir[33:])
		}
	}
	return ""
}

// segment returns the n-th path component (0-based, after the leading slash).
func segment(path string, n int) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if n < len(parts) {
		return parts[n]
	}
	return ""
}

// stripVersion drops a trailing "-<digits...>" version from a nix derivation
// name ("curl-8.6.0" → "curl", "python3-3.12.1" → "python3").
func stripVersion(name string) string {
	for i := 1; i < len(name); i++ {
		if name[i-1] == '-' && name[i] >= '0' && name[i] <= '9' {
			return name[:i-1]
		}
	}
	return name
}

const pkgQueryTimeout = 3 * time.Second

func (c *pkgCache) query(path string) string {
	candidates := []string{path}
	// merged-/usr: dpkg may list /bin/x while exe reads /usr/bin/x (or vice versa).
	if strings.HasPrefix(path, "/usr/") {
		candidates = append(candidates, strings.TrimPrefix(path, "/usr"))
	} else if strings.HasPrefix(path, "/bin/") || strings.HasPrefix(path, "/sbin/") || strings.HasPrefix(path, "/lib") {
		candidates = append(candidates, "/usr"+path)
	}
	for _, p := range candidates {
		if c.dpkg {
			if name := runQuery("dpkg-query", "-S", p); name != "" {
				// "curl: /usr/bin/curl" or "libc6:amd64: /usr/bin/x"
				if pkg, _, ok := strings.Cut(name, ": "); ok {
					pkg, _, _ = strings.Cut(pkg, ":")
					if !strings.Contains(pkg, " ") {
						return "deb:" + pkg
					}
				}
			}
		}
		if c.rpm {
			if name := runQuery("rpm", "-qf", "--qf", "%{NAME}", p); name != "" && !strings.Contains(name, " ") {
				return "rpm:" + name
			}
		}
	}
	return ""
}

func runQuery(bin string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), pkgQueryTimeout)
	defer cancel()
	out, err := childproc.Output(ctx, bin, args...) // via the helper: see childproc
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}
