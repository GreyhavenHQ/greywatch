package keylog

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// Hostile or odd input: every case must end in a bounded buffer, an error,
// or the right result.

func TestKeyLineTooLongSkipsOnlyThatLine(t *testing.T) {
	ix := NewIndex(time.Hour)
	rnd := strings.Repeat("ab", 32)
	in := "# " + strings.Repeat("x", 600) + "\nCLIENT_HANDSHAKE_TRAFFIC_SECRET " + rnd + " 01\n"
	if n := ix.Add(strings.NewReader(in)); n != 1 {
		t.Fatalf("stored %d of 1 valid lines after a long line", n)
	}
}

// A writer without O_APPEND keeps its offset after the file is emptied:
// its next line follows a NUL hole longer than any key line.
func TestKeyFileNULHole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	w, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	k := NewCollector(path, nil, nil)
	for i := 0; i < 8; i++ {
		_, _ = fmt.Fprintf(w, "CLIENT_HANDSHAKE_TRAFFIC_SECRET %s %s\n", strings.Repeat("ab", 32), strings.Repeat("11", 32))
	}
	k.ReadKeys() // reads, then empties the file; w's offset stays
	_, _ = fmt.Fprintf(w, "CLIENT_HANDSHAKE_TRAFFIC_SECRET %s 01\n", strings.Repeat("cd", 32))
	k.ReadKeys()
	var r [32]byte
	for i := range r {
		r[i] = 0xcd
	}
	if s, _ := k.ix.Get(r); s == nil {
		t.Fatal("key after the NUL hole was not read")
	}
}

func TestH1ConflictingContentLengthIsAnError(t *testing.T) {
	c := &h1Conn{lim: DefaultLimits}
	if err := c.feed(ClientToServer, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := c.feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok")); err == nil {
		t.Fatal("a response Go rejects must fail the connection, not stall it")
	}
}

// A long response is consumed as it arrives: nothing is held but the
// kept body head.
func TestH1LongBodyIsNotBuffered(t *testing.T) {
	c := &h1Conn{lim: DefaultLimits}
	_ = c.feed(ClientToServer, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	const size = 16 << 20
	_ = c.feed(ServerToClient, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", size)))
	chunk := make([]byte, 16384)
	for i := 0; i < size/len(chunk); i++ {
		if err := c.feed(ServerToClient, chunk); err != nil {
			t.Fatal(err)
		}
		if len(c.srv) > len(chunk) {
			t.Fatalf("server bytes held: %d", len(c.srv))
		}
	}
	got := c.take()
	if len(got) != 1 || !got[0].Complete || len(got[0].ResponseBody) != DefaultLimits.MaxResponseBody || !got[0].ResponseTruncated {
		t.Fatalf("got %d txns", len(got))
	}
}

func TestH1Chunked(t *testing.T) {
	c := &h1Conn{lim: DefaultLimits}
	_ = c.feed(ClientToServer, []byte("POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))
	resp := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n"
	for i := 0; i < len(resp); i++ { // one byte at a time
		if err := c.feed(ServerToClient, []byte{resp[i]}); err != nil {
			t.Fatal(err)
		}
	}
	got := c.take()
	if len(got) != 1 || string(got[0].RequestBody) != "abc" || string(got[0].ResponseBody) != "hello world" || !got[0].Complete {
		t.Fatalf("%+v", got)
	}
}

// HEAD, 204 and 304 have no body whatever the headers say; the next
// response on the connection must not wait for the close.
func TestH1HeadThenGet(t *testing.T) {
	c := &h1Conn{lim: DefaultLimits}
	_ = c.feed(ClientToServer, []byte("HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = c.feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	if got := c.take(); len(got) != 2 || string(got[1].ResponseBody) != "ok" {
		t.Fatalf("got %d before close", len(got))
	}
}

func TestH1CutByCloseIsNotComplete(t *testing.T) {
	c := &h1Conn{lim: DefaultLimits}
	_ = c.feed(ClientToServer, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = c.feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"))
	got := c.close()
	if len(got) != 1 || got[0].Complete || string(got[0].ResponseBody) != "short" {
		t.Fatalf("%+v", got)
	}
}

func TestNonHTTPClientIsBounded(t *testing.T) {
	p := newHTTPParser(DefaultLimits)
	bin := bytes.Repeat([]byte{0x16, 0x03}, 8192)
	var err error
	for i := 0; i < 1024 && err == nil; i++ {
		err = p.feed(ClientToServer, bin)
	}
	if err == nil {
		t.Fatal("16 MiB of non-HTTP client bytes were held")
	}
}

func TestServerBytesBeforeClientAreBounded(t *testing.T) {
	p := newHTTPParser(DefaultLimits)
	junk := make([]byte, 16384)
	var err error
	for i := 0; i < 1024 && err == nil; i++ {
		err = p.feed(ServerToClient, junk)
	}
	if err == nil {
		t.Fatal("16 MiB of server bytes were held before any client byte")
	}
}

func h2frame(typ, flags byte, sid uint32, p []byte) []byte {
	b := []byte{byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p)), typ, flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[5:], sid)
	return append(b, p...)
}

func TestH2ContinuationFloodIsAnError(t *testing.T) {
	c := newH2(DefaultLimits)
	_ = c.feed(ServerToClient, h2frame(h2Headers, 0, 1, []byte{0x88}))
	junk := make([]byte, 16384)
	var err error
	for i := 0; i < 4096 && err == nil; i++ { // 64 MiB
		err = c.feed(ServerToClient, h2frame(h2Continuation, 0, 1, junk))
	}
	if err == nil || len(c.side[ServerToClient].block) > maxH2Block {
		t.Fatalf("header block %d bytes, err %v", len(c.side[ServerToClient].block), err)
	}
}

func TestH2StreamsAreBounded(t *testing.T) {
	c := newH2(DefaultLimits)
	junk := make([]byte, 1024)
	// Server-pushed streams (even ids) are dropped.
	for sid := uint32(2); sid < 2000; sid += 2 {
		if err := c.feed(ServerToClient, h2frame(h2Data, 0, sid, junk)); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.streams) != 0 {
		t.Fatalf("%d pushed streams kept", len(c.streams))
	}
	var err error
	for sid := uint32(1); sid < 2000 && err == nil; sid += 2 {
		err = c.feed(ServerToClient, h2frame(h2Data, 0, sid, junk))
	}
	if err == nil || len(c.streams) > maxH2Streams {
		t.Fatalf("%d streams, err %v", len(c.streams), err)
	}
}

// A connection swept as idle that sends again is reported once
// (keylog_dropped), not as a missing chunk, and its rest dropped.
func TestSweptConnectionComesBackReported(t *testing.T) {
	var events []audit.Event
	k := NewCollector(filepath.Join(t.TempDir(), "k"), nil, func(e audit.Event) { events = append(events, e) })
	now := time.Unix(1000, 0)
	k.now = func() time.Time { return now }
	k.Ingest(endpointwire.TLSChunkFrame{ConnID: "a", Dir: 0, Seq: 0, Data: []byte{0x17, 3, 3, 0, 1}})
	now = now.Add(3 * time.Minute)
	k.Sweep()
	events = nil
	k.Ingest(endpointwire.TLSChunkFrame{ConnID: "a", Dir: 0, Seq: 1, Data: []byte{0}})
	k.Ingest(endpointwire.TLSChunkFrame{ConnID: "a", Dir: 0, Seq: 2, Data: []byte{0}})
	k.Ingest(endpointwire.TLSChunkFrame{ConnID: "a", End: true, Chunks: [2]int{3, 0}})
	if len(events) != 1 || events[0].Reason != audit.KeylogDropped {
		t.Fatalf("events: %+v", events)
	}
	if k.Len() != 0 {
		t.Fatal("connection not closed")
	}
}
