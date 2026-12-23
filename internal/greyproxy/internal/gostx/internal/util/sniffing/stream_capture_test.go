package sniffing

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"
)

// flushWriter records writes and flushes, implementing http.Flusher so
// copyStreamingBody exercises the per-chunk flush path.
type flushWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	flushes int
}

func (w *flushWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
func (w *flushWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flushes++
}
func (w *flushWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// slowReader yields chunks one per Read, sleeping delay before each so the copy
// spans multiple capture intervals — modeling a long-lived streaming response.
type slowReader struct {
	chunks [][]byte
	i      int
	delay  time.Duration
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.i >= len(r.chunks) {
		return 0, io.EOF
	}
	time.Sleep(r.delay)
	n := copy(p, r.chunks[r.i])
	r.i++
	return n, nil
}

// TestCopyStreamingBody_RelaysAndCapturesIncrementally: every byte reaches the
// client, each chunk is flushed live, and interim snapshots fire on cadence
// during a long stream (not just at the end) — the property that lets a
// never-closing streaming response be captured.
func TestCopyStreamingBody_RelaysAndCapturesIncrementally(t *testing.T) {
	chunks := [][]byte{[]byte("Hello "), []byte("streaming "), []byte("world!")}
	want := "Hello streaming world!"

	w := &flushWriter{}
	r := &slowReader{chunks: chunks, delay: 10 * time.Millisecond}

	var updates int
	copyStreamingBody(w, r, 5*time.Millisecond, func() { updates++ })

	if got := w.String(); got != want {
		t.Errorf("relayed %q, want %q (must forward every byte)", got, want)
	}
	if w.flushes < len(chunks) {
		t.Errorf("flushes = %d, want >= %d (one per chunk for live streaming)", w.flushes, len(chunks))
	}
	if updates < 1 {
		t.Errorf("interim updates = %d, want >= 1 (must capture mid-stream, not only at end)", updates)
	}
	if updates > len(chunks) {
		t.Errorf("interim updates = %d, want <= %d (throttled to the interval)", updates, len(chunks))
	}
}

// TestCopyStreamingBody_ThrottlesToInterval: a huge interval yields no interim
// emits while still relaying everything — confirms cadence throttling and that
// the caller's final emit is what reports a short/fast response.
func TestCopyStreamingBody_ThrottlesToInterval(t *testing.T) {
	w := &flushWriter{}
	r := &slowReader{chunks: [][]byte{[]byte("ab"), []byte("cd")}, delay: time.Millisecond}

	var updates int
	copyStreamingBody(w, r, time.Hour, func() { updates++ })

	if got := w.String(); got != "abcd" {
		t.Errorf("relayed %q, want %q", got, "abcd")
	}
	if updates != 0 {
		t.Errorf("interim updates = %d, want 0 (interval far exceeds stream duration)", updates)
	}
}

// TestCopyStreamingBody_StopsOnWriteError: a dead client (write error) ends the
// relay promptly instead of draining the whole upstream stream.
func TestCopyStreamingBody_StopsOnWriteError(t *testing.T) {
	r := &slowReader{chunks: [][]byte{[]byte("x"), []byte("y"), []byte("z")}, delay: time.Millisecond}
	var updates int
	copyStreamingBody(errWriter{}, r, time.Millisecond, func() { updates++ })
	// Should have returned after the first failed write, not read all 3 chunks.
	if r.i > 1 {
		t.Errorf("read %d chunks after write error, want <= 1 (should stop when client is gone)", r.i)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
