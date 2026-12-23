package httpbody

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func TestDecodeContentEncodings(t *testing.T) {
	plain := []byte(`{"ok":true,"text":"` + strings.Repeat("hello ", 200) + `"}`)
	var br, zl bytes.Buffer
	bw := brotli.NewWriter(&br)
	_, _ = bw.Write(plain)
	_ = bw.Close()
	zw := zlib.NewWriter(&zl)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	ze, _ := zstd.NewWriter(nil)
	zs := ze.EncodeAll(plain, nil)
	_ = ze.Close()

	for _, tc := range []struct {
		name, enc string
		body      []byte
		want      []byte
		wantEnc   string
	}{
		{"gzip", "gzip", gz(plain), plain, "gzip"},
		{"x-gzip upper", "X-GZIP", gz(plain), plain, "x-gzip"},
		{"br", "br", br.Bytes(), plain, "br"},
		{"deflate zlib", "deflate", zl.Bytes(), plain, "deflate"},
		{"zstd", "zstd", zs, plain, "zstd"},
		{"two layers", "gzip, br", func() []byte {
			var b bytes.Buffer
			w := brotli.NewWriter(&b)
			_, _ = w.Write(gz(plain))
			_ = w.Close()
			return b.Bytes()
		}(), plain, "gzip, br"},
		{"identity", "identity", plain, plain, ""},
		{"none", "", plain, plain, ""},
		{"unknown kept", "compress", []byte{1, 2, 3}, []byte{1, 2, 3}, "compress (not decoded: unknown encoding)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := map[string][]string{}
			if tc.enc != "" {
				h["Content-Encoding"] = []string{tc.enc}
			}
			c := &store.HTTPContent{ResponseHeaders: h, ResponseBody: tc.body}
			decodeContent(c)
			if !bytes.Equal(c.ResponseBody, tc.want) || c.ResponseEncoding != tc.wantEnc {
				t.Fatalf("got %d bytes, enc %q", len(c.ResponseBody), c.ResponseEncoding)
			}
		})
	}
}

// A body cut by the capture cap decodes as far as it goes.
func TestDecodeContentPartial(t *testing.T) {
	plain := []byte(strings.Repeat("abcdefghij", 5000))
	full := gz(plain)
	c := &store.HTTPContent{
		ResponseHeaders: map[string][]string{"content-encoding": {"gzip"}},
		ResponseBody:    full[:len(full)/2],
	}
	decodeContent(c)
	if c.ResponseEncoding != "gzip, partial" || len(c.ResponseBody) == 0 || !bytes.HasPrefix(plain, c.ResponseBody) {
		t.Fatalf("enc %q, %d bytes", c.ResponseEncoding, len(c.ResponseBody))
	}
}

// A body that is not what the header says stays as captured.
func TestDecodeContentBadBodyKept(t *testing.T) {
	c := &store.HTTPContent{
		RequestHeaders: map[string][]string{"Content-Encoding": {"gzip"}},
		RequestBody:    []byte("not gzip"),
	}
	decodeContent(c)
	if string(c.RequestBody) != "not gzip" || !strings.HasPrefix(c.RequestEncoding, "gzip (not decoded:") {
		t.Fatalf("body %q enc %q", c.RequestBody, c.RequestEncoding)
	}
}

// decodeContent is the API's use of Decode (internal/local/api), for these tests.
func decodeContent(c *store.HTTPContent) {
	c.RequestBody, c.RequestEncoding = Decode(c.RequestBody, c.RequestHeaders)
	c.ResponseBody, c.ResponseEncoding = Decode(c.ResponseBody, c.ResponseHeaders)
}
