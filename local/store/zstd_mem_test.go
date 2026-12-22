package store

import (
	"bytes"
	"runtime"
	"sync"
	"testing"
)

// The store's encoder keeps a bounded history however many writes run at
// once (a profile showed 8 x 16 MiB with the default: one encoder per CPU).
func TestEncoderMemory(t *testing.T) {
	s := openTest(t, t.TempDir())
	src := bytes.Repeat([]byte("greywatch zstd history 0123456789 "), 300_000) // ~10 MB
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.enc.EncodeAll(src, nil)
		}()
	}
	wg.Wait()
	if grew := int64(heap()) - int64(before); grew > 48<<20 {
		t.Fatalf("the encoder keeps %d MB", grew>>20)
	}
	runtime.KeepAlive(src)
}
