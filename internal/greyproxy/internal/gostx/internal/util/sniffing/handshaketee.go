package sniffing

import (
	"bytes"
	"io"
	"sync"
)

// maxHandshakeTee bounds what handshakeTee keeps: one TLS record (16 KiB
// plaintext plus the 5-byte header). The handshake's first record, the
// ServerHello, is all the recorder uses (ro.TLS.ServerHello).
const maxHandshakeTee = 16384 + 5

// handshakeTee writes to w and keeps a copy of the first maxHandshakeTee
// bytes until stop. The MITM's TLS server writes the client's side through
// it.
//
// The upstream code used
// io.MultiWriter(buf, conn) for the life of the connection, so after the
// handshake buf kept every byte sent to the client until the connection
// closed: a long download held about twice its size in the capture process.
type handshakeTee struct {
	w   io.Writer
	mu  sync.Mutex
	buf *bytes.Buffer // nil after stop
}

func newHandshakeTee(w io.Writer) *handshakeTee {
	return &handshakeTee{w: w, buf: &bytes.Buffer{}}
}

func (t *handshakeTee) Write(p []byte) (int, error) {
	t.mu.Lock()
	if t.buf != nil {
		if room := maxHandshakeTee - t.buf.Len(); room > 0 {
			t.buf.Write(p[:min(len(p), room)])
		}
	}
	t.mu.Unlock()
	return t.w.Write(p)
}

// stop ends the copy and returns what was kept; later writes go to w only.
func (t *handshakeTee) stop() *bytes.Buffer {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buf
	t.buf = nil
	if b == nil {
		b = &bytes.Buffer{}
	}
	return b
}
