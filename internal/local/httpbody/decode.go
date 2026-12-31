// Package httpbody decodes captured HTTP bodies by their Content-Encoding
// (the capture keeps what was on the wire).
package httpbody

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// maxDecoded bounds the output of one decoded body.
const maxDecoded = 8 << 20

// maxLayers bounds the Content-Encoding layers that are decoded (curl's
// limit). The sender picks the number, and each layer costs a decoder and a
// copy of up to maxDecoded bytes in the user's writer: 1,200 gzip layers
// stalled it 4 s. Real servers send one.
const maxLayers = 5

// Decode undoes the Content-Encoding of a captured body (h: the message's
// headers). It returns the decoded bytes and what was decoded ("gzip",
// "br, partial" for a body cut by the capture cap or at maxDecoded, "" when nothing was
// encoded); a body that cannot be decoded comes back as captured, with the
// reason in the second value.
func Decode(body []byte, h map[string][]string) ([]byte, string) {
	return decodeBody(body, h)
}

// Partial reports whether Decode's second value names decoded bytes that are
// not the whole body: the capture cap or maxDecoded cut them.
func Partial(enc string) bool { return strings.HasSuffix(enc, partialMark) }

const partialMark = ", partial"

func decodeBody(body []byte, h map[string][]string) ([]byte, string) {
	encs := contentEncodings(h)
	if len(body) == 0 || len(encs) == 0 {
		return body, ""
	}
	if len(encs) > maxLayers {
		return body, strings.Join(encs[:maxLayers], ", ") + ", … (not decoded: too many encodings)"
	}
	out, partial := body, false
	// Encodings apply in order, so they are undone in reverse.
	for i := len(encs) - 1; i >= 0; i-- {
		dec, cut, err := decodeOne(out, encs[i])
		if err != nil {
			return body, strings.Join(encs, ", ") + " (not decoded: " + err.Error() + ")"
		}
		out, partial = dec, partial || cut
	}
	enc := strings.Join(encs, ", ")
	if partial {
		enc += partialMark
	}
	return out, enc
}

// contentEncodings lists the Content-Encoding values, without identity.
func contentEncodings(h map[string][]string) []string {
	var out []string
	for k, vs := range h {
		if !strings.EqualFold(k, "Content-Encoding") {
			continue
		}
		for _, v := range vs {
			for _, e := range strings.Split(v, ",") {
				if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e != "identity" {
					out = append(out, e)
				}
			}
		}
	}
	return out
}

var errUnknownEncoding = errors.New("unknown encoding")

// decodeOne decodes one layer. cut reports a stream that ended early (the
// capture cap) after at least some output.
func decodeOne(b []byte, enc string) (out []byte, cut bool, err error) {
	var r io.Reader
	switch enc {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, false, err
		}
		r = zr
	case "deflate":
		// "deflate" is zlib by the spec, raw deflate in practice too.
		if zr, err := zlib.NewReader(bytes.NewReader(b)); err == nil {
			r = zr
		} else {
			r = flate.NewReader(bytes.NewReader(b))
		}
	case "br":
		r = brotli.NewReader(bytes.NewReader(b))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderMaxMemory(maxDecoded*2))
		if err != nil {
			return nil, false, err
		}
		defer zr.Close()
		r = zr
	default:
		return nil, false, errUnknownEncoding
	}
	out, err = io.ReadAll(io.LimitReader(r, maxDecoded+1))
	if len(out) > maxDecoded {
		return out[:maxDecoded], true, nil
	}
	if err != nil {
		if len(out) == 0 {
			return nil, false, err
		}
		return out, true, nil // a body cut by the capture cap
	}
	return out, false, nil
}
