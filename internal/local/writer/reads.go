package writer

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// Compact read log. Reads are held per (process, folder)
// until the process has been idle in that folder for BurstIdle, or the entry
// is older than BurstMaxAge. Then: BurstFiles or more distinct files become
// one burst row; fewer go to the read index, one row per (exe, file, hour).

const (
	BurstFiles      = 20
	BurstIdle       = 30 * time.Second
	BurstMaxAge     = 10 * time.Minute
	maxPendingReads = 500_000
	// Approximate fixed costs of an entry and of a read (headers, map and
	// slice slots), for the byte count.
	pendingDirCost = 256
	readCost       = 64
)

// maxPendingBytes bounds the memory of the held reads: the count alone let
// 20,000 reads in deep folders hold 80 MiB. Above it
// (or above maxPendingReads), the entries with the oldest last read are
// decided until 3/4 of both limits: a scan that still runs keeps its burst
// whole, and the next read does not cross the limit again at once (deciding every entry split the running bursts). A variable for
// a test.
var maxPendingBytes = 32 << 20

type readKey struct{ session, dir string }

type pendingDir struct {
	exe, profile string
	opened, seen time.Time         // writer clock: first and last read added
	names        map[string]string // the file names, each kept once
	reads        []readEvent
	bytes        int    // counted in readAgg.bytes
	last         uint64 // readAgg.seq at the last read: the order of last reads
}

type readEvent struct {
	name string
	ts   int64
}

type indexKey struct {
	exe, path string
	hour      int64
}

type readAgg struct {
	pending map[readKey]*pendingDir
	n       int    // reads held
	bytes   int    // their approximate memory
	seq     uint64 // counts reads: a strict order where the clock ties
}

// over reports that too much is held: the next decide takes the oldest
// entries (oldest).
func (a *readAgg) over() bool { return a.n > maxPendingReads || a.bytes > maxPendingBytes }

// oldest returns the entries with the oldest last read whose decision takes
// the held reads under 3/4 of both limits. A single entry larger than that
// is taken too: memory stays bounded, though its burst splits.
func (a *readAgg) oldest() map[readKey]bool {
	keys := make([]readKey, 0, len(a.pending))
	for k := range a.pending {
		keys = append(keys, k)
	}
	// By the order of the last read, not its time: many reads share a
	// millisecond.
	slices.SortFunc(keys, func(x, y readKey) int { return cmp.Compare(a.pending[x].last, a.pending[y].last) })
	n, bytes := a.n, a.bytes
	evict := map[readKey]bool{}
	for _, k := range keys {
		if n <= maxPendingReads*3/4 && bytes <= maxPendingBytes*3/4 {
			break
		}
		p := a.pending[k]
		evict[k] = true
		n -= len(p.reads)
		bytes -= p.bytes
	}
	return evict
}

func (a *readAgg) add(now time.Time, session, exe, profile, path string, ts int64) {
	if a.pending == nil {
		a.pending = map[readKey]*pendingDir{}
	}
	i := strings.LastIndexByte(path, '/')
	dir, name := path[:i+1], path[i+1:]
	p := a.pending[readKey{session, dir}]
	before := 0
	if p == nil {
		// Copies: a substring keeps the whole path in memory.
		k := readKey{strings.Clone(session), strings.Clone(dir)}
		p = &pendingDir{exe: exe, profile: profile, opened: now, names: map[string]string{}}
		p.bytes = pendingDirCost + len(k.session) + len(k.dir) + len(exe) + len(profile)
		a.pending[k] = p
	} else {
		before = p.bytes
	}
	p.seen = now
	a.seq++
	p.last = a.seq
	kept, ok := p.names[name]
	if !ok {
		kept = strings.Clone(name)
		p.names[kept] = kept
		p.bytes += len(kept) + readCost
	}
	p.reads = append(p.reads, readEvent{kept, ts})
	p.bytes += readCost
	a.bytes += p.bytes - before
	a.n++
}

// decide moves finished entries (or all, with force, or when too much is
// held) into the batch as burst rows or read-index rows.
func (a *readAgg) decide(now time.Time, force bool, b *store.Batch) {
	if len(a.pending) == 0 {
		return
	}
	var evict map[readKey]bool
	if !force && a.over() {
		evict = a.oldest()
	}
	idx := map[indexKey]*store.ReadRow{}
	for k, p := range a.pending {
		if !force && !evict[k] && now.Sub(p.seen) < BurstIdle && now.Sub(p.opened) < BurstMaxAge {
			continue
		}
		delete(a.pending, k)
		a.n -= len(p.reads)
		a.bytes -= p.bytes
		if len(p.names) >= BurstFiles {
			names := make([]string, 0, len(p.names))
			for n := range p.names {
				names = append(names, n)
			}
			first, last := p.reads[0].ts, p.reads[0].ts
			for _, r := range p.reads {
				first, last = min(first, r.ts), max(last, r.ts)
			}
			b.Bursts = append(b.Bursts, store.BurstRow{
				Session: k.session, Exe: p.exe, Profile: p.profile,
				Dir: k.dir, First: first, Last: last, Names: names,
			})
			continue
		}
		counted := map[indexKey]bool{}
		for _, r := range p.reads {
			ik := indexKey{p.exe, k.dir + r.name, r.ts / 3_600_000}
			row := idx[ik]
			if row == nil {
				row = &store.ReadRow{
					Exe: p.exe, Path: ik.path, Hour: ik.hour, First: r.ts, Last: r.ts,
					Session: k.session, Profile: p.profile,
				}
				idx[ik] = row
			}
			row.First, row.Last = min(row.First, r.ts), max(row.Last, r.ts)
			row.N++
			if !counted[ik] { // one process per (session, dir) entry
				counted[ik] = true
				row.Procs++
			}
		}
	}
	for _, row := range idx {
		b.Reads = append(b.Reads, *row)
	}
}
