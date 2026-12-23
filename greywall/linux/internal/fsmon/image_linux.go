//go:build linux

package fsmon

import (
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// imageReady reports whether the tree's entry for process pid (started at
// start) runs the image whose inode the kernel saw (exeIno; 0: unknown,
// ready). A kernel record (a sensitive read, a local rule decision) can
// come before fanotify's exec event, which names a short-lived process's
// image; until then the tree has the parent's image. wait bounds how old
// a pending exec note may be (2 * wait).
func (m *Monitor) imageReady(pid int32, start, exeIno uint64, wait time.Duration, inos *inoCache) bool {
	if exeIno == 0 {
		return true
	}
	m.treeMu.Lock()
	pi, ok := m.tree[pid]
	m.treeMu.Unlock()
	if !ok || (pi.start != 0 && pi.start != start) {
		return false
	}
	img := pi.self.Path
	if img == "" {
		img = pi.identity.Path
	}
	if img != "" && inos.of(img) == exeIno {
		return true
	}
	// fanotify read the exec after the process was gone (cat): its note
	// has the image. When the note's file is the kernel's image, the entry
	// takes it (its own image and local profile, as an exec does).
	m.rt.lateMu.Lock()
	pe, noted := m.rt.pendingExec.get(pid)
	m.rt.lateMu.Unlock()
	if !noted || !pe.valid || time.Since(pe.seen) > 2*wait || inos.of(pe.path) != exeIno {
		return false
	}
	l := m.localLayer(pi.uid)
	m.treeMu.Lock()
	defer m.treeMu.Unlock()
	cur, ok := m.tree[pid]
	if !ok || cur.start != pi.start {
		return false
	}
	m.tree[pid] = withLocal(l, cur, pe.id)
	m.noteLocalProc(pid)
	return true
}

// inoCache is a path's inode number, cached for a few seconds.
type inoCache struct {
	mu sync.Mutex
	m  map[string]inoAt
}

type inoAt struct {
	ino uint64
	at  time.Time
}

// of is p's inode number (0: none).
func (c *inoCache) of(p string) uint64 {
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.m[p]; ok && now.Sub(e.at) < 5*time.Second {
		c.mu.Unlock()
		return e.ino
	}
	c.mu.Unlock()
	var st unix.Stat_t
	var ino uint64
	if unix.Stat(p, &st) == nil {
		ino = st.Ino
	}
	c.mu.Lock()
	if c.m == nil || len(c.m) >= 4096 {
		c.m = map[string]inoAt{}
	}
	c.m[p] = inoAt{ino, now}
	c.mu.Unlock()
	return ino
}
