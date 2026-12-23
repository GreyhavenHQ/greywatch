package main

import (
	"os"
	"path/filepath"
	"testing"
)

// dedupeDrainHeader is the pure function deciding whether a drained batch is a
// redelivery of one already stored (see fsevents_darwin.go). These cases
// exhaust the (incarnation, drain_id) comparison without touching disk.
func TestDedupeDrainHeaderSkipsExactRedelivery(t *testing.T) {
	prev := drainHeader{DrainID: 3, Incarnation: "abc"}
	hdr := drainHeader{DrainID: 3, Incarnation: "abc"}
	if !dedupeDrainHeader(prev, hdr) {
		t.Error("an identical (incarnation, drain_id) must be recognized as a redelivery")
	}
}

func TestDedupeDrainHeaderAdmitsNewDrainID(t *testing.T) {
	prev := drainHeader{DrainID: 3, Incarnation: "abc"}
	hdr := drainHeader{DrainID: 4, Incarnation: "abc"}
	if dedupeDrainHeader(prev, hdr) {
		t.Error("a new drain_id from the same incarnation must not be skipped")
	}
}

func TestDedupeDrainHeaderAdmitsNewIncarnation(t *testing.T) {
	// A restarted extension resets drain_id back to 1, so a different
	// incarnation with the SAME drain_id must not be mistaken for a redelivery.
	prev := drainHeader{DrainID: 1, Incarnation: "abc"}
	hdr := drainHeader{DrainID: 1, Incarnation: "xyz"}
	if dedupeDrainHeader(prev, hdr) {
		t.Error("a new incarnation must not be skipped even when drain_id matches")
	}
}

func TestDedupeDrainHeaderNeverSkipsFirstRun(t *testing.T) {
	// Zero-value prev means nothing has been persisted yet (fresh endpoint, or
	// the watermark file doesn't exist/parse) — the very first batch must
	// always be stored.
	if dedupeDrainHeader(drainHeader{}, drainHeader{DrainID: 1, Incarnation: "abc"}) {
		t.Error("no watermark yet: the first batch must never be skipped")
	}
}

// splitDrainHeader must tell a genuine {drain_id, incarnation} header apart
// from a legacy (pre-drain-header) extension's first frame — which decodes
// into the same two-field struct with both left zero, since neither
// "drain_id" nor "incarnation" appears in an FsEventFrame — using the
// non-empty-incarnation signal a real header always carries.
func TestSplitDrainHeader(t *testing.T) {
	frame := `{"ts":1,"kind":"fs","payload":{"path":"/a","op":"open","result":"observe"}}`

	t.Run("real header, multi-line", func(t *testing.T) {
		hdr, body, hadHeader := splitDrainHeader([]byte(`{"drain_id":5,"incarnation":"abc"}` + "\n" + frame + "\n"))
		if !hadHeader {
			t.Fatal("a real header must be recognized")
		}
		if hdr != (drainHeader{DrainID: 5, Incarnation: "abc"}) {
			t.Errorf("hdr = %+v", hdr)
		}
		if string(body) != frame+"\n" {
			t.Errorf("body = %q, want just the frame", body)
		}
	})

	t.Run("headerless multi-line batch (legacy extension)", func(t *testing.T) {
		batch := frame + "\n" + frame + "\n"
		hdr, body, hadHeader := splitDrainHeader([]byte(batch))
		if hadHeader {
			t.Fatalf("an ordinary frame must never be mistaken for a header, got %+v", hdr)
		}
		if string(body) != batch {
			t.Errorf("body must be the WHOLE input (nothing eaten as a fake header), got %q", body)
		}
	})

	t.Run("headerless single-line batch (no newline at all)", func(t *testing.T) {
		hdr, body, hadHeader := splitDrainHeader([]byte(frame))
		if hadHeader {
			t.Fatalf("got %+v, want no header", hdr)
		}
		if string(body) != frame {
			t.Errorf("body = %q, want the single frame unchanged", body)
		}
	})
}

// A watermark saved to disk must load back byte-for-byte, and a missing file
// must degrade to the zero value (never skips) rather than erroring.
func TestDrainWatermarkRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events-fs.drain")

	if got := loadDrainWatermark(path); got != (drainHeader{}) {
		t.Fatalf("missing watermark file should load as zero value, got %+v", got)
	}

	want := drainHeader{DrainID: 7, Incarnation: "abc-123"}
	if err := saveDrainWatermark(path, want); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got := loadDrainWatermark(path); got != want {
		t.Fatalf("loaded watermark = %+v, want %+v", got, want)
	}

	// A malformed file (e.g. torn write) degrades to zero rather than panicking
	// or propagating a parse error to the caller.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("corrupt watermark: %v", err)
	}
	if got := loadDrainWatermark(path); got != (drainHeader{}) {
		t.Fatalf("malformed watermark should load as zero value, got %+v", got)
	}
}
