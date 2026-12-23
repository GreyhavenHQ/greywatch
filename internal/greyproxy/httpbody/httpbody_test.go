package httpbody

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"strings"
	"testing"
)

func gzipB(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func flateB(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.DefaultCompression)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

// Raw (headerless) DEFLATE decodes via the flate fallback when zlib rejects the
// missing zlib header — some servers send "deflate" as raw DEFLATE.
func TestDecode_RawDeflate(t *testing.T) {
	const payload = "raw deflate payload, no zlib header"
	got, trunc := Decode(flateB(t, payload), "deflate", 1<<20)
	if got != payload || trunc {
		t.Errorf("raw deflate: got %q trunc=%v, want %q/false", got, trunc, payload)
	}
}

// The cap applies to the DECODED text and the read is bounded, so a highly
// compressible payload (compression bomb) can't expand past the cap.
func TestDecode_DecodedCapBounded(t *testing.T) {
	huge := strings.Repeat("A", 4<<20) // 4 MiB → tiny gzipped
	const max = 64 << 10
	got, trunc := Decode(gzipB(t, huge), "gzip", max)
	if !trunc {
		t.Error("expected truncated=true for over-cap decoded body")
	}
	if len(got) != max {
		t.Errorf("decoded len = %d, want cap %d", len(got), max)
	}
}
