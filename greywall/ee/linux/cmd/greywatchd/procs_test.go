//go:build linux

package main

import (
	"testing"
	"time"
)

func TestBootToWall(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	boot := func() (uint64, bool) { return 50 * uint64(time.Second), true }
	if got := bootToWall(48*uint64(time.Second)+500*uint64(time.Millisecond), now, boot); got != now.UnixMilli()-1500 {
		t.Fatalf("1.5 s ago: %d", now.UnixMilli()-got)
	}
	for _, at := range []uint64{0, 51 * uint64(time.Second)} { // no time; ahead of the clock
		if got := bootToWall(at, now, boot); got != now.UnixMilli() {
			t.Fatalf("at %d: %d", at, got)
		}
	}
	if got := bootToWall(1, now, func() (uint64, bool) { return 0, false }); got != now.UnixMilli() {
		t.Fatalf("no clock: %d", got)
	}
	// The real clock: an event now is now.
	b, ok := bootNow()
	if !ok {
		t.Fatal("CLOCK_BOOTTIME")
	}
	if d := time.Now().UnixMilli() - bootToWall(b, time.Now(), bootNow); d < -5 || d > 1000 {
		t.Fatalf("real clock off by %d ms", d)
	}
}
