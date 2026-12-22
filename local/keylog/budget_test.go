package keylog

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// Pipelined requests with no response are bounded.
func TestH1WaitingRequestsAreBounded(t *testing.T) {
	p := newHTTPParser(DefaultLimits)
	req := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	var err error
	n := 0
	for ; n < 400000 && err == nil; n++ {
		err = p.feed(ClientToServer, req)
	}
	if err == nil {
		t.Fatalf("%d requests waiting for a response were held", n)
	}
}

// Open HTTP/2 streams share one body budget; past it bodies are cut.
func TestH2BodiesShareTheFlowBudget(t *testing.T) {
	c := newH2(DefaultLimits)
	data := make([]byte, 16384)
	for sid := uint32(1); sid < 2*maxH2Streams; sid += 2 {
		for i := 0; i < 96; i++ { // 1.5 MiB per stream
			if err := c.feed(ServerToClient, h2frame(h2Data, 0, sid, data)); err != nil {
				t.Fatal(err)
			}
			if err := c.feed(ClientToServer, h2frame(h2Data, 0, sid, data[:4096])); err != nil {
				t.Fatal(err)
			}
		}
	}
	held := 0
	for _, s := range c.streams {
		held += len(s.req.head) + len(s.req.tail) + len(s.resp.head)
	}
	if held > DefaultLimits.MaxFlowBodies {
		t.Fatalf("open streams hold %d body bytes", held)
	}
}

// Finished exchanges give their bytes back to the flow budget.
func TestFlowBudgetIsReleased(t *testing.T) {
	c := newH2(DefaultLimits)
	var enc bytes.Buffer
	he := hpack.NewEncoder(&enc)
	block := func(fields ...string) []byte {
		enc.Reset()
		for i := 0; i < len(fields); i += 2 {
			_ = he.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
		}
		return append([]byte(nil), enc.Bytes()...)
	}
	data := make([]byte, 16384)
	if err := c.feed(ClientToServer, []byte(h2Preface)); err != nil {
		t.Fatal(err)
	}
	for sid := uint32(1); sid < 400; sid += 2 {
		frames := [][]byte{
			h2frame(h2Headers, h2FlagEndHeaders, sid, block(":method", "POST", ":path", "/", ":authority", "x")),
			h2frame(h2Data, h2FlagEndStream, sid, data),
		}
		for _, f := range frames {
			if err := c.feed(ClientToServer, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	var srv bytes.Buffer
	se := hpack.NewEncoder(&srv)
	for sid := uint32(1); sid < 400; sid += 2 {
		srv.Reset()
		_ = se.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		if err := c.feed(ServerToClient, h2frame(h2Headers, h2FlagEndHeaders, sid, srv.Bytes())); err != nil {
			t.Fatal(err)
		}
		if err := c.feed(ServerToClient, h2frame(h2Data, h2FlagEndStream, sid, data)); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.take(); len(got) != 200 || len(c.streams) != 0 || c.bud.bodies != 0 || c.bud.headers != 0 {
		t.Fatalf("txns %d streams %d budget %+v", len(got), len(c.streams), *c.bud)
	}

	p := newHTTPParser(DefaultLimits)
	for i := 0; i < 300; i++ {
		_ = p.feed(ClientToServer, []byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"))
		if err := p.feed(ServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")); err != nil {
			t.Fatal(err)
		}
	}
	if got := p.take(); len(got) != 300 || p.h1.bud.bodies != 0 || p.h1.bud.headers != 0 {
		t.Fatalf("txns %d budget %+v", len(got), *p.h1.bud)
	}
}

// A small header block that references a large table entry many times
// must not decode into a huge header list.
func TestH2HeaderListIsBounded(t *testing.T) {
	c := newH2(DefaultLimits)
	var enc bytes.Buffer
	he := hpack.NewEncoder(&enc)
	_ = he.WriteField(hpack.HeaderField{Name: "x", Value: strings.Repeat("v", 3900)})
	blk := append(enc.Bytes(), bytes.Repeat([]byte{0x80 | 62}, 200<<10)...) // indexed: the entry above
	err := c.feed(ClientToServer, append([]byte(h2Preface), h2frame(h2Headers, h2FlagEndHeaders, 1, blk)...))
	if err == nil || len(c.side[ClientToServer].fields) > maxH2List/32 {
		t.Fatalf("err %v, %d fields kept", err, len(c.side[ClientToServer].fields))
	}
}
