package writer

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func heap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// deepPath is a path of about 4000 bytes in folder d, file f.
func deepPath(d, f int) string {
	return fmt.Sprintf("/home/u/%s/d%d/f%d", strings.Repeat("x", 3950), d, f)
}

// Reads in many deep folders: the held memory stays near maxPendingBytes,
// and the count follows the real heap. Before, 20,000 such reads held
// 80 MiB; the count limit is 500,000 reads.
func TestPendingReadsBytes(t *testing.T) {
	var a readAgg
	now := time.Unix(1_700_000_000, 0)
	base := heap()
	maxHeld, decided := 0, 0
	for i := 0; i < 20_000; i++ {
		a.add(now, "s", "exe", "default", deepPath(i, 0), int64(i))
		maxHeld = max(maxHeld, a.bytes)
		if a.over() {
			var b store.Batch
			a.decide(now, false, &b)
			decided += len(b.Reads)
			if a.bytes > maxPendingBytes*3/4 {
				t.Fatalf("after a decision %d bytes held, want at most 3/4 of %d", a.bytes, maxPendingBytes)
			}
		}
	}
	if decided == 0 {
		t.Fatal("never over the byte limit")
	}
	if maxHeld > maxPendingBytes+8<<10 {
		t.Fatalf("held %d bytes, limit %d", maxHeld, maxPendingBytes)
	}
	// The count is an estimate (fixed costs per entry and read), and the
	// heap varies with the Go version and the race detector: a factor of 2
	// either way is deliberate slack. It still fails when the count misses
	// a whole kind of memory. Stable in 10 runs
	// on macOS, 10 on Linux and 5 with -race (Go 1.26).
	real := int(heap() - base)
	if a.bytes == 0 || real > 2*a.bytes || a.bytes > 2*real {
		t.Errorf("count %d bytes, heap %d bytes", a.bytes, real)
	}
	runtime.KeepAlive(&a)
}

// Many reads in one deep folder keep the short file names, not the full
// paths they came from (a substring keeps its whole string).
func TestPendingReadNamesCopied(t *testing.T) {
	var a readAgg
	now := time.Unix(1_700_000_000, 0)
	base := heap()
	for i := 0; i < 10_000; i++ {
		a.add(now, "s", "exe", "default", deepPath(0, i), int64(i))
	}
	// The names and reads take about 1.3 MiB; 4 MiB is deliberate slack for
	// the Go version and the race detector. Full paths kept by substrings
	// would be about 40 MiB.
	if got := int(heap() - base); got > 4<<20 {
		t.Fatalf("10,000 reads of 4000-byte paths in one folder hold %d bytes", got)
	}
	runtime.KeepAlive(&a)
}

// The writer decides the held reads as soon as they are over the limit, not
// on its next tick (here an hour away).
func TestWriterDecidesReadsOverLimit(t *testing.T) {
	old := maxPendingBytes
	maxPendingBytes = 1 << 20 // few rows to write: fast under -race
	t.Cleanup(func() { maxPendingBytes = old })
	st, w := setup(t, Options{NoDissect: true, FlushInterval: time.Hour})
	stop := run(w)
	defer stop()
	n := maxPendingBytes/4000 + 100
	for i := 0; i < n; i++ {
		// A full queue drops a frame (capture never waits): send it again,
		// so a slow writer (-race) still reaches the limit.
		for !w.Fs(readFrame("s-scan", "scan", deepPath(i, 0), i, nil)) {
			time.Sleep(time.Millisecond)
		}
	}
	for d := time.Now().Add(30 * time.Second); time.Now().Before(d); time.Sleep(20 * time.Millisecond) {
		if hits, _ := st.WhoRead(deepPath(0, 0), store.Query{}); len(hits) == 1 {
			return
		}
	}
	t.Fatalf("no read row before the tick (dropped %d, written %d, batches %d, failed %d)", w.dropped.Load(), w.written.Load(), w.batches.Load(), w.failed.Load())
}

// Over the limit, the entries with the oldest last read are decided first:
// a scan that still runs keeps its burst whole (every
// entry was decided, and a running scan became two bursts, or index rows
// below 20 files).
func TestPendingReadsOverKeepsActiveBurst(t *testing.T) {
	old := maxPendingBytes
	maxPendingBytes = 1 << 20
	t.Cleanup(func() { maxPendingBytes = old })
	var a readAgg
	t0 := time.Unix(1_700_000_000, 0)
	// A running scan: 10 files so far, read last.
	scan := func(i int, now time.Time) {
		a.add(now, "s-scan", "scan", "default", fmt.Sprintf("/data/big/f%d", i), int64(i))
	}
	for i := 0; i < 10; i++ {
		scan(i, t0)
	}
	// Older reads in other folders, until over the limit; the scan goes on.
	now := t0
	for d := 0; !a.over(); d++ {
		now = now.Add(time.Millisecond)
		a.add(now.Add(-time.Hour), "s", "exe", "default", deepPath(d, 0), int64(d))
		if d%100 == 0 {
			scan(10+d/100, now)
		}
	}
	var b store.Batch
	a.decide(now, false, &b)
	if len(b.Reads) == 0 {
		t.Fatal("nothing decided over the limit")
	}
	if a.over() || a.bytes > maxPendingBytes*3/4 {
		t.Fatalf("%d bytes held after the decision, want at most 3/4 of %d", a.bytes, maxPendingBytes)
	}
	if p := a.pending[readKey{"s-scan", "/data/big/"}]; p == nil {
		t.Fatal("the running scan was decided")
	}
	for _, r := range b.Reads {
		if strings.HasPrefix(r.Path, "/data/big/") {
			t.Fatalf("the running scan became index rows: %s", r.Path)
		}
	}
	if len(b.Bursts) != 0 {
		t.Fatalf("%d bursts written, want none", len(b.Bursts))
	}
	// A forced decision (drain) still takes every entry.
	a.decide(now, true, &b)
	if len(a.pending) != 0 || a.n != 0 || a.bytes != 0 {
		t.Fatalf("after a forced decision: %d entries, %d reads, %d bytes", len(a.pending), a.n, a.bytes)
	}
}
