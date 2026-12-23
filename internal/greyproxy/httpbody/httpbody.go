// Package httpbody decodes a captured HTTP body into readable, size-capped
// plaintext: it undoes the Content-Encoding a body was recorded with.
//
// The MITM boundary records a body as it appeared on the wire, still
// compressed, so the endpoint has to decode before a dissector can parse it.
package httpbody

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// MaxDecodedBytes caps a decompressed body so a highly compressible payload (or
// a compression bomb) cannot blow up memory or a stored row. The compressed body
// is already size-capped at capture; this bounds the DECODED text.
const MaxDecodedBytes = 512 * 1024 // 512 KiB

// zstdMaxWindow is the largest zstd window decoded: the HTTP limit (RFC 9659,
// as internal/local/httpbody).
const zstdMaxWindow = 8 << 20

// Decode decompresses body per contentEncoding and caps the result to max bytes. An identity/unknown encoding, or a decode that yields nothing,
// falls back to capping the raw bytes (never worse than the undecoded body). A
// stream cut short upstream decodes to partial plaintext, flagged truncated.
func Decode(body []byte, contentEncoding string, max int) (string, bool) {
	r, closeFn, ok := contentDecoder(body, contentEncoding)
	if !ok {
		return capString(body, max)
	}
	if closeFn != nil {
		defer closeFn()
	}
	decoded, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if len(decoded) == 0 {
		return capString(body, max)
	}
	truncated := err != nil || len(decoded) > max
	if len(decoded) > max {
		decoded = decoded[:max]
	}
	return string(decoded), truncated
}

// capString returns body as a string, cut to max bytes and flagged when cut.
func capString(body []byte, max int) (string, bool) {
	if len(body) <= max {
		return string(body), false
	}
	return string(body[:max]), true
}

// contentDecoder returns a reader that decompresses body per its Content-Encoding
// and an optional cleanup func. ok is false for identity/unknown encodings or a
// malformed compressed header, signalling the caller to keep the raw bytes. Only
// the outermost (last) token of a comma-listed encoding is handled — multi-layer
// content-encoding is vanishingly rare in practice.
func contentDecoder(body []byte, contentEncoding string) (io.Reader, func(), bool) {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if i := strings.LastIndex(enc, ","); i >= 0 {
		enc = strings.TrimSpace(enc[i+1:])
	}
	switch enc {
	case "", "identity":
		return nil, nil, false
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, nil, false
		}
		return gr, func() { _ = gr.Close() }, true
	case "br":
		return brotli.NewReader(bytes.NewReader(body)), nil, true
	case "zstd":
		// The frame header names the window, and the decoder allocates it
		// before it reads a byte: a 10-byte frame could cost 512 MiB.
		// HTTP zstd windows are at most 8 MiB (RFC
		// 9659), so a larger one is refused (raw bytes kept); one decoder
		// goroutine, since a body is small.
		zr, err := zstd.NewReader(bytes.NewReader(body),
			zstd.WithDecoderMaxWindow(zstdMaxWindow), zstd.WithDecoderMaxMemory(zstdMaxWindow),
			zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, nil, false
		}
		return zr, zr.Close, true
	case "deflate":
		// HTTP "deflate" is nominally zlib-wrapped, but some servers send raw
		// DEFLATE; try zlib first, fall back to raw flate.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			return zr, func() { _ = zr.Close() }, true
		}
		fr := flate.NewReader(bytes.NewReader(body))
		return fr, func() { _ = fr.Close() }, true
	default:
		return nil, nil, false
	}
}
