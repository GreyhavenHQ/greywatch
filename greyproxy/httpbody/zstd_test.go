package httpbody

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// zstdBomb is a 10-byte zstd frame that declares a 512 MiB window and holds
// one RLE byte: magic, a header with no content size,
// window descriptor exponent 19 (2^29), and a last RLE block of size 1.
var zstdBomb = []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x98, 0x0b, 0x00, 0x00, 'A'}

func allocDuring(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// A zstd frame that declares a huge window does not make the decoder
// allocate it: the window is limited to what HTTP zstd allows (8 MiB).
func TestDecode_ZstdWindowBounded(t *testing.T) {
	var got string
	n := allocDuring(func() { got, _ = Decode(zstdBomb, "zstd", MaxDecodedBytes) })
	if n > 32<<20 {
		t.Fatalf("decoding a 10-byte frame allocated %d MiB", n>>20)
	}
	if got == "A" {
		t.Fatalf("a frame over the window limit decoded")
	}
}

// Ordinary zstd bodies, streamed (no content size) and single-segment,
// still decode.
func TestDecode_Zstd(t *testing.T) {
	payload := strings.Repeat("zstd body; ", 1000)
	one, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	single := one.EncodeAll([]byte(payload), nil)
	var stream bytes.Buffer
	w, err := zstd.NewWriter(&stream, zstd.WithWindowSize(8<<20))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(payload))
	_ = w.Close()
	for name, body := range map[string][]byte{"single": single, "stream 8 MiB window": stream.Bytes()} {
		got, trunc := Decode(body, "zstd", 1<<20)
		if got != payload || trunc {
			t.Errorf("%s: got %d bytes trunc=%v", name, len(got), trunc)
		}
	}
}
