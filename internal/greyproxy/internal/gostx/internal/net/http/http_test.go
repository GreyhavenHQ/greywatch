package http

import (
	"bytes"
	"io"
	"testing"
)

// drain reads b to EOF through the recorder, like the proxy relaying a body.
func drain(t *testing.T, b *Body) {
	t.Helper()
	if _, err := io.Copy(io.Discard, b); err != nil {
		t.Fatalf("drain: %v", err)
	}
}

func TestBodyTail_StreamFitsHead_NoTail(t *testing.T) {
	src := bytes.Repeat([]byte("a"), 100)
	b := NewBodyWithTail(io.NopCloser(bytes.NewReader(src)), 200, 50)
	drain(t, b)
	if got := b.Tail(); got != nil {
		t.Errorf("Tail() = %d bytes, want nil (stream fit head budget)", len(got))
	}
	if !bytes.Equal(b.Content(), src) {
		t.Errorf("Content() lost data")
	}
}

func TestBodyTail_Overflow_ReturnsTrueTail(t *testing.T) {
	// 1000 bytes, head budget 300, tail 100 → Tail must be bytes [900:1000].
	src := make([]byte, 1000)
	for i := range src {
		src[i] = byte(i % 251)
	}
	b := NewBodyWithTail(io.NopCloser(bytes.NewReader(src)), 300, 100)
	drain(t, b)
	if !bytes.Equal(b.Content(), src[:300]) {
		t.Errorf("Content() = %d bytes, want first 300", len(b.Content()))
	}
	if got := b.Tail(); !bytes.Equal(got, src[900:]) {
		t.Errorf("Tail() wrong: got %d bytes, want src[900:1000]", len(got))
	}
}

func TestBodyTail_OverflowSmallerThanRing(t *testing.T) {
	// 350 bytes, head 300, ring 100 → only 50 overflow bytes exist; Tail is them.
	src := make([]byte, 350)
	for i := range src {
		src[i] = byte(i % 251)
	}
	b := NewBodyWithTail(io.NopCloser(bytes.NewReader(src)), 300, 100)
	drain(t, b)
	if got := b.Tail(); !bytes.Equal(got, src[300:]) {
		t.Errorf("Tail() = %v, want the 50 overflow bytes", got)
	}
}

func TestBodyTail_TinyReads_CrossingBoundary(t *testing.T) {
	// iotest-style 1-byte reads exercise the crossing read and ring wrap.
	src := make([]byte, 500)
	for i := range src {
		src[i] = byte(i % 251)
	}
	b := NewBodyWithTail(io.NopCloser(iotest1{bytes.NewReader(src)}), 128, 64)
	drain(t, b)
	if got := b.Tail(); !bytes.Equal(got, src[500-64:]) {
		t.Errorf("Tail() wrong under 1-byte reads")
	}
}

type iotest1 struct{ r io.Reader }

func (o iotest1) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return o.r.Read(p)
}

func TestBody_NoTailConfigured_Unchanged(t *testing.T) {
	src := bytes.Repeat([]byte("x"), 400)
	b := NewBody(io.NopCloser(bytes.NewReader(src)), 100)
	drain(t, b)
	if got := b.Tail(); got != nil {
		t.Errorf("NewBody must not record a tail")
	}
	if len(b.Content()) != 100 {
		t.Errorf("Content() = %d bytes, want 100", len(b.Content()))
	}
}
