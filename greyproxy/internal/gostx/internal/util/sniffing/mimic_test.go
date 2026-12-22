package sniffing

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestNoMimicBounded: the no-mimic list never holds more than its bound, drops
// ended entries, and evicts the entry that ends first when full.
func TestNoMimicBounded(t *testing.T) {
	l := &hostUntil{max: 8}
	now := time.Now()
	for i := range 100 {
		l.add(fmt.Sprintf("h%d.example", i), now.Add(time.Duration(i+1)*time.Minute), now)
	}
	if n := l.len(); n != 8 {
		t.Fatalf("len = %d, want 8", n)
	}
	// The 8 latest-ending hosts stay.
	if !l.active("h99.example", now) || l.active("h0.example", now) {
		t.Errorf("eviction kept the wrong hosts")
	}
	// A full list drops ended entries on add.
	later := now.Add(200 * time.Minute)
	l.add("new.example", later.Add(time.Hour), later)
	if n := l.len(); n != 1 {
		t.Errorf("len after add = %d, want 1 (ended entries swept)", n)
	}
	// An ended entry goes on lookup.
	l.add("short.example", later.Add(time.Minute), later)
	if l.active("short.example", later.Add(2*time.Minute)) || l.len() != 1 {
		t.Errorf("ended entry still active or kept")
	}
	// An empty host (no SNI) is a valid key.
	l.add("", later.Add(time.Hour), later)
	if !l.active("", later) {
		t.Errorf("empty host not active")
	}
}

func TestNoMimicConcurrent(t *testing.T) {
	l := &hostUntil{max: 16}
	now := time.Now()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				h := fmt.Sprintf("g%d-%d", g, i)
				l.add(h, now.Add(time.Minute), now)
				_ = l.active(h, now)
			}
		}()
	}
	wg.Wait()
	if n := l.len(); n > 16 {
		t.Errorf("len = %d, want <= 16", n)
	}
}
