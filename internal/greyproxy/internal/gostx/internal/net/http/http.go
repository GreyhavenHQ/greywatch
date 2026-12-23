package http

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
)

func GetClientIP(req *http.Request) net.IP {
	if req == nil {
		return nil
	}
	// cloudflare CDN
	sip := req.Header.Get("CF-Connecting-IP")
	if sip == "" {
		ss := strings.Split(req.Header.Get("X-Forwarded-For"), ",")
		if len(ss) > 0 && ss[0] != "" {
			sip = ss[0]
		}
	}
	if sip == "" {
		sip = req.Header.Get("X-Real-Ip")
	}

	return net.ParseIP(sip)
}

type Body struct {
	r          io.ReadCloser
	buf        bytes.Buffer
	length     int64
	recordSize int

	// The ring (tailCap/tailBuf/tailPos/tailWritten) holds the last tailCap
	// bytes seen AFTER the head record budget was exhausted, so the true
	// ending of an over-budget stream stays available (Tail). tailBuf is
	// allocated lazily on first overflow byte — streams that fit the head
	// budget pay nothing.
	tailCap     int
	tailBuf     []byte
	tailPos     int
	tailWritten int
}

func NewBody(r io.ReadCloser, maxRecordSize int) *Body {
	return &Body{r: r, recordSize: maxRecordSize}
}

// NewBodyWithTail is NewBody plus a rolling tail: once the head budget is
// spent, the last tailSize bytes of the remaining stream are retained for
// Tail(). tailSize <= 0 disables the ring (identical to NewBody).
func NewBodyWithTail(r io.ReadCloser, maxRecordSize, tailSize int) *Body {
	return &Body{r: r, recordSize: maxRecordSize, tailCap: tailSize}
}

func (p *Body) Read(b []byte) (n int, err error) {
	n, err = p.r.Read(b)
	p.length += int64(n)

	chunk := b[:n]
	if p.recordSize > 0 {
		head := chunk
		if len(head) > p.recordSize {
			head = head[:p.recordSize]
		}
		p.buf.Write(head)
		p.recordSize -= n
		chunk = chunk[len(head):] // bytes past the head budget on a crossing read
	}
	if len(chunk) > 0 && p.tailCap > 0 {
		p.writeTail(chunk)
	}

	return
}

// writeTail appends c to the rolling ring, keeping only the last tailCap bytes.
func (p *Body) writeTail(c []byte) {
	if p.tailBuf == nil {
		p.tailBuf = make([]byte, p.tailCap)
	}
	if len(c) >= p.tailCap {
		copy(p.tailBuf, c[len(c)-p.tailCap:])
		p.tailPos, p.tailWritten = 0, p.tailCap
		return
	}
	n := copy(p.tailBuf[p.tailPos:], c)
	copy(p.tailBuf, c[n:])
	p.tailPos = (p.tailPos + len(c)) % p.tailCap
	p.tailWritten += len(c)
	if p.tailWritten > p.tailCap {
		p.tailWritten = p.tailCap
	}
}

// Tail returns the final bytes (at most the configured tail size) of a stream
// that overflowed the head record budget, in order — or nil when the stream fit
// the budget (Content already holds its ending) or no tail was configured.
func (p *Body) Tail() []byte {
	if p.tailWritten == 0 {
		return nil
	}
	out := make([]byte, p.tailWritten)
	if p.tailWritten < p.tailCap {
		copy(out, p.tailBuf[:p.tailWritten])
		return out
	}
	n := copy(out, p.tailBuf[p.tailPos:])
	copy(out[n:], p.tailBuf[:p.tailPos])
	return out
}

func (p *Body) Close() error {
	return p.r.Close()
}

func (p *Body) Content() []byte {
	return p.buf.Bytes()
}

func (p *Body) Length() int64 {
	return p.length
}
