package httpbody

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
	"time"
)

// nested is plain gzipped n times, with its Content-Encoding header.
func nested(t *testing.T, plain []byte, n int) ([]byte, map[string][]string) {
	t.Helper()
	b := plain
	for i := 0; i < n; i++ {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(b); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		b = buf.Bytes()
	}
	return b, map[string][]string{"Content-Encoding": {strings.TrimSuffix(strings.Repeat("gzip, ", n), ", ")}}
}

// A sender picks the number of layers; each costs a decoder and a copy of
// up to maxDecoded bytes in the user's writer. 1,200 layers stalled the
// writer 4 s. More than maxLayers are not decoded.
func TestDecodeLayerLimit(t *testing.T) {
	plain := bytes.Repeat([]byte("greywatch "), 1000)
	body, h := nested(t, plain, maxLayers)
	if out, enc := Decode(body, h); !bytes.Equal(out, plain) || strings.Contains(enc, "not decoded") {
		t.Fatalf("%d layers: not decoded (%q)", maxLayers, enc)
	}
	body, h = nested(t, plain, maxLayers+1)
	out, enc := Decode(body, h)
	if !bytes.Equal(out, body) || !strings.Contains(enc, "too many encodings") {
		t.Fatalf("%d layers: got %d bytes, %q; want the body as captured, too many encodings", maxLayers+1, len(out), enc)
	}
	body, h = nested(t, plain, 1200)
	start := time.Now()
	out, enc = Decode(body, h)
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("1200 layers took %v", d)
	}
	if !bytes.Equal(out, body) || !strings.Contains(enc, "too many encodings") {
		t.Fatalf("1200 layers: got %d bytes, %q", len(out), enc)
	}
}
