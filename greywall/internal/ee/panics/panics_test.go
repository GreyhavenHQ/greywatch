package panics

import (
	"runtime/debug"
	"strings"
	"testing"
)

func capture(t *testing.T) *[]string {
	t.Helper()
	sitesMu.Lock()
	clear(sites) // each test starts with fresh per-site counts
	sitesMu.Unlock()
	var lines []string
	SetOutput(func(l string) { lines = append(lines, l) })
	t.Cleanup(func() { SetOutput(nil) })
	return &lines
}

//go:noinline
func faultA() { panic("fault a") }

//go:noinline
func faultB(i int) int { return []int{1}[i] } // an index error panics through the runtime

// recoverAndLog recovers f's panic and logs it in the deferred function, as
// the capture's goroutines do.
func recoverAndLog(f func()) {
	defer func() {
		if p := recover(); p != nil {
			Log("flow 1", "flow closed", p)
		}
	}()
	f()
}

func stacks(lines []string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "goroutine ") {
			n++
		}
	}
	return n
}

// Site is the function that panicked, also past runtime frames.
func TestSite(t *testing.T) {
	var a, b string
	func() {
		defer func() { _ = recover(); a = Site(debug.Stack()) }()
		faultA()
	}()
	func() {
		defer func() { _ = recover(); b = Site(debug.Stack()) }()
		faultB(5)
	}()
	if !strings.Contains(a, "panics.faultA") || !strings.Contains(a, "panics_test.go:") {
		t.Fatalf("site a %q", a)
	}
	if !strings.Contains(b, "panics.faultB") {
		t.Fatalf("site b %q", b)
	}
	if Site([]byte("goroutine 1 [running]:\nmain.main()\n")) != "" {
		t.Fatal("a stack without a panic has a site")
	}
}

// Stacks are limited per site, so many panics at one site
// do not hide the first stack of another.
func TestLogPerSite(t *testing.T) {
	lines := capture(t)
	start := Count()
	for range 5 {
		recoverAndLog(faultA)
	}
	if got := stacks(*lines); got != 3 {
		t.Fatalf("site a: %d stacks for 5 panics, want 3", got)
	}
	recoverAndLog(func() { faultB(5) })
	if got := stacks(*lines); got != 4 {
		t.Fatalf("site b's first panic logged no stack (%d stacks)", got)
	}
	if len(*lines) != 6 || !strings.HasPrefix((*lines)[0], "flow 1: panic ") || !strings.Contains((*lines)[0], "flow closed: fault a") {
		t.Fatalf("lines %q", (*lines)[0])
	}
	if Count() != start+6 {
		t.Fatalf("count %d", Count())
	}
}

// LogStack uses the stack it is given (taken where the panic was recovered).
func TestLogStack(t *testing.T) {
	lines := capture(t)
	var stack []byte
	func() {
		defer func() { _ = recover(); stack = debug.Stack() }()
		faultA()
	}()
	LogStack("key log", "step skipped", "fault a", stack)
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "panics.faultA") {
		t.Fatalf("line %q", *lines)
	}
}
