package keylog

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// Txn is one HTTP exchange read from a decrypted connection. Bodies are as
// on the wire (Content-Encoding intact), cut like the MITM capture.
type Txn struct {
	Method, Host, URI, Proto string
	Status                   int
	RequestHeaders           http.Header
	ResponseHeaders          http.Header
	RequestBody              []byte
	RequestBodyTail          []byte
	RequestTruncated         bool
	ResponseBody             []byte
	ResponseTruncated        bool
	// Complete is false for an exchange cut by the connection's end.
	Complete bool
}

// Limits caps the kept bodies.
type Limits struct {
	MaxRequestBody  int // head of the request body
	RequestTail     int // last bytes of a cut request body (conversations)
	MaxResponseBody int
	// MaxFlowBodies bounds the body bytes the open exchanges of one
	// connection hold together; past it their bodies are cut (marked
	// truncated). MaxFlowHeaders bounds their header bytes, with a fixed
	// cost per exchange; past it the connection fails.
	MaxFlowBodies, MaxFlowHeaders int
}

// DefaultLimits match the MITM capture's order of size. One connection
// holds at most about 16 MiB: MaxPending (8 MiB) undecoded, 6 MiB of
// bodies, 1.5 MiB of headers and two HPACK tables (maxH2Table each).
var DefaultLimits = Limits{
	MaxRequestBody: 256 << 10, RequestTail: 128 << 10, MaxResponseBody: 1 << 20,
	MaxFlowBodies: 6 << 20, MaxFlowHeaders: 3 << 19,
}

// exchangeCost is what one open exchange is counted for beyond its header
// bytes (its Txn, header map and stream state).
const exchangeCost = 512

var errFlowHeaders = errors.New("keylog: open exchanges hold too many header bytes")

// flowBudget counts what the open exchanges of one connection hold. A nil
// budget bounds nothing (parser tests).
type flowBudget struct {
	bodies, bodiesMax   int
	headers, headersMax int
}

func newBudget(lim Limits) *flowBudget {
	b := &flowBudget{bodiesMax: lim.MaxFlowBodies, headersMax: lim.MaxFlowHeaders}
	if b.bodiesMax <= 0 {
		b.bodiesMax = DefaultLimits.MaxFlowBodies
	}
	if b.headersMax <= 0 {
		b.headersMax = DefaultLimits.MaxFlowHeaders
	}
	return b
}

func (b *flowBudget) bodyRoom() int {
	if b == nil {
		return math.MaxInt
	}
	return max(0, b.bodiesMax-b.bodies)
}

func (b *flowBudget) addBodies(n int) {
	if b != nil {
		b.bodies += n
	}
}

func (b *flowBudget) addHeaders(n int) error {
	if b == nil {
		return nil
	}
	if b.headers+n > b.headersMax {
		return errFlowHeaders
	}
	b.headers += n
	return nil
}

func (b *flowBudget) releaseHeaders(n int) {
	if b != nil {
		b.headers -= n
	}
}

type body struct {
	head, tail []byte
	headMax    int
	tailMax    int
	cut        bool
	bud        *flowBudget // counts head and tail until release
}

func (b *body) write(p []byte) {
	if room := b.headMax - len(b.head); room > 0 && !b.cut {
		// Once cut (by the flow budget), the head never grows again: it
		// must stay the body's first bytes.
		n := min(room, len(p), b.bud.bodyRoom())
		b.head = append(b.head, p[:n]...)
		b.bud.addBodies(n)
		p = p[n:]
	}
	if len(p) == 0 {
		return
	}
	b.cut = true
	if b.tailMax > 0 {
		before := len(b.tail)
		if len(p) > b.bud.bodyRoom() {
			// No room left in the flow: keep no tail at all rather than
			// one that is not the body's end.
			b.bud.addBodies(-before)
			b.tail, b.tailMax = nil, 0
			return
		}
		// Trim only past twice the tail, so a long body costs O(bytes),
		// not a tail-sized copy per write.
		b.tail = append(b.tail, p...)
		if len(b.tail) > 2*b.tailMax {
			b.tail = append(b.tail[:0], b.tail[len(b.tail)-b.tailMax:]...)
		}
		b.bud.addBodies(len(b.tail) - before)
	}
}

// release stops counting the body in the flow budget (its exchange ended;
// the bytes now belong to the emitted Txn).
func (b *body) release() {
	b.bud.addBodies(-(len(b.head) + len(b.tail)))
	b.bud = nil
}

// tailBytes is the kept tail: the body's last tailMax bytes.
func (b *body) tailBytes() []byte {
	if over := len(b.tail) - b.tailMax; over > 0 {
		return b.tail[over:]
	}
	return b.tail
}

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// httpParser reads the decrypted application data of both directions.
type httpParser struct {
	lim     Limits
	proto   int // 0 unknown, 1 HTTP/1.1, 2 HTTP/2
	pending [2][]byte
	done    []Txn
	h1      *h1Conn
	h2      *h2Conn
}

func newHTTPParser(lim Limits) *httpParser { return &httpParser{lim: lim} }

func (p *httpParser) take() []Txn {
	out := p.done
	p.done = nil
	return out
}

func (p *httpParser) feed(d Dir, data []byte) error {
	if p.proto == 0 {
		p.pending[d] = append(p.pending[d], data...)
		if len(p.pending[d]) > maxH1Pending {
			return errors.New("keylog: no HTTP request from the client")
		}
		c := p.pending[ClientToServer]
		switch {
		case len(c) >= len(h2Preface) && string(c[:len(h2Preface)]) == h2Preface:
			p.proto, p.h2 = 2, newH2(p.lim)
		case len(c) > 0 && !strings.HasPrefix(h2Preface, string(c[:min(len(c), len(h2Preface))])):
			p.proto, p.h1 = 1, &h1Conn{lim: p.lim, bud: newBudget(p.lim)}
		default:
			return nil // not enough client bytes to tell
		}
		for _, dd := range []Dir{ClientToServer, ServerToClient} {
			buf := p.pending[dd]
			p.pending[dd] = nil
			if err := p.feed(dd, buf); err != nil {
				return err
			}
		}
		return nil
	}
	var err error
	if p.proto == 2 {
		err = p.h2.feed(d, data)
		p.done = append(p.done, p.h2.take()...)
	} else {
		err = p.h1.feed(d, data)
		p.done = append(p.done, p.h1.take()...)
	}
	return err
}

// buffered is the bytes held while they cannot be parsed yet (a partial
// message head, frame or header block; bytes before the protocol is known).
func (p *httpParser) buffered() int {
	n := len(p.pending[0]) + len(p.pending[1])
	if p.h1 != nil {
		n += len(p.h1.cli) + len(p.h1.srv)
	}
	if p.h2 != nil {
		for i := range p.h2.side {
			n += len(p.h2.side[i].buf) + len(p.h2.side[i].block)
		}
	}
	return n
}

func (p *httpParser) close() []Txn {
	switch p.proto {
	case 1:
		p.done = append(p.done, p.h1.close()...)
	case 2:
		p.done = append(p.done, p.h2.close()...)
	}
	return p.take()
}

// --- HTTP/2 -------------------------------------------------------------------

type h2Stream struct {
	t               Txn
	req, resp       body
	reqEnd, respEnd bool
	gotResp         bool
	meta            int // header bytes counted in the flow budget
}

type h2Side struct {
	buf      []byte
	dec      *hpack.Decoder
	block    []byte
	blockSID uint32
	blockEnd bool // END_STREAM on the HEADERS that opened the block
	push     bool // block belongs to a PUSH_PROMISE (decode and drop)
	// The block being decoded: its fields and their size (RFC 9113 §6.5.2);
	// past maxH2List the rest is decoded but not kept.
	fields   []hpack.HeaderField
	listSize int
}

type h2Conn struct {
	lim     Limits
	bud     *flowBudget
	side    [2]h2Side
	streams map[uint32]*h2Stream
	done    []Txn
	preface bool
}

func newH2(lim Limits) *h2Conn {
	c := &h2Conn{lim: lim, bud: newBudget(lim), streams: map[uint32]*h2Stream{}}
	for i := range c.side {
		sd := &c.side[i]
		sd.dec = hpack.NewDecoder(4096, func(f hpack.HeaderField) {
			if sd.listSize += int(f.Size()); sd.listSize > maxH2List {
				sd.dec.SetEmitEnabled(false) // keep the table in step, keep no fields
				return
			}
			sd.fields = append(sd.fields, f)
		})
		sd.dec.SetAllowedMaxDynamicTableSize(maxH2Table)
		sd.dec.SetMaxStringLength(maxH2List)
	}
	return c
}

// decode decodes the side's header block (always: keeps HPACK in step).
func (sd *h2Side) decode() ([]hpack.HeaderField, error) {
	sd.fields, sd.listSize = sd.fields[:0], 0
	sd.dec.SetEmitEnabled(true)
	if _, err := sd.dec.Write(sd.block); err != nil {
		return nil, err
	}
	if err := sd.dec.Close(); err != nil {
		return nil, err
	}
	if sd.listSize > maxH2List {
		return nil, errors.New("keylog: HTTP/2 header list too large")
	}
	return sd.fields, nil
}

func (c *h2Conn) take() []Txn {
	out := c.done
	c.done = nil
	return out
}

// Bounds: open streams (their bodies and headers share the flow budget),
// one header block (HEADERS plus CONTINUATION), its decoded size, and the
// HPACK dynamic table either side may use.
const (
	maxH2Streams = 256
	maxH2Block   = 256 << 10
	maxH2List    = 256 << 10
	maxH2Table   = 256 << 10
)

// stream returns the stream, creating it. Either side may come first (a
// retry decrypts one direction, then the other), but only client-initiated
// streams (odd ids) are kept: server-pushed streams (even ids) are dropped.
func (c *h2Conn) stream(id uint32) (*h2Stream, error) {
	s := c.streams[id]
	if s == nil {
		if id%2 == 0 {
			return nil, nil
		}
		if len(c.streams) >= maxH2Streams {
			return nil, errors.New("keylog: too many open HTTP/2 streams")
		}
		// Either side may open it (the server's direction may decrypt
		// first), so a server can open odd ids too: the stream count and
		// the flow budget bound what it can make the parser hold.
		if err := c.bud.addHeaders(exchangeCost); err != nil {
			return nil, err
		}
		s = &h2Stream{t: Txn{Proto: "HTTP/2.0", RequestHeaders: http.Header{}, ResponseHeaders: http.Header{}}, meta: exchangeCost}
		s.req = body{headMax: c.lim.MaxRequestBody, tailMax: c.lim.RequestTail, bud: c.bud}
		s.resp = body{headMax: c.lim.MaxResponseBody, bud: c.bud}
		c.streams[id] = s
	}
	return s, nil
}

func (c *h2Conn) finish(id uint32, complete bool) {
	s := c.streams[id]
	if s == nil {
		return
	}
	delete(c.streams, id)
	s.req.release()
	s.resp.release()
	c.bud.releaseHeaders(s.meta)
	if s.t.Method == "" {
		return
	}
	s.t.RequestBody, s.t.RequestBodyTail, s.t.RequestTruncated = s.req.head, s.req.tailBytes(), s.req.cut
	s.t.ResponseBody, s.t.ResponseTruncated = s.resp.head, s.resp.cut
	s.t.Complete = complete
	c.done = append(c.done, s.t)
}

func (c *h2Conn) close() []Txn {
	for id := range c.streams {
		c.finish(id, false)
	}
	return c.take()
}

const (
	h2Data         = 0
	h2Headers      = 1
	h2RstStream    = 3
	h2PushPromise  = 5
	h2Continuation = 9

	h2FlagEndStream  = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20
)

func (c *h2Conn) feed(d Dir, data []byte) error {
	sd := &c.side[d]
	sd.buf = append(sd.buf, data...)
	if d == ClientToServer && !c.preface {
		if len(sd.buf) < len(h2Preface) {
			return nil
		}
		sd.buf = sd.buf[len(h2Preface):]
		c.preface = true
	}
	for len(sd.buf) >= 9 {
		n := int(sd.buf[0])<<16 | int(sd.buf[1])<<8 | int(sd.buf[2])
		if len(sd.buf) < 9+n {
			return nil
		}
		typ, flags := sd.buf[3], sd.buf[4]
		sid := binary.BigEndian.Uint32(sd.buf[5:9]) & 0x7fffffff
		payload := sd.buf[9 : 9+n]
		sd.buf = sd.buf[9+n:]
		if err := c.frame(d, sd, typ, flags, sid, payload); err != nil {
			return err
		}
	}
	if len(sd.buf) == 0 {
		sd.buf = nil // let a large consumed buffer go
	}
	return nil
}

func unpad(flags byte, p []byte) ([]byte, error) {
	if flags&h2FlagPadded == 0 {
		return p, nil
	}
	if len(p) < 1 || int(p[0]) > len(p)-1 {
		return nil, errors.New("keylog: bad h2 padding")
	}
	return p[1 : len(p)-int(p[0])], nil
}

func (c *h2Conn) frame(d Dir, sd *h2Side, typ, flags byte, sid uint32, p []byte) error {
	switch typ {
	case h2Data:
		p, err := unpad(flags, p)
		if err != nil {
			return err
		}
		s, err := c.stream(sid)
		if err != nil {
			return err
		}
		if s == nil {
			break // a pushed stream
		}
		if d == ClientToServer {
			s.req.write(p)
			s.reqEnd = s.reqEnd || flags&h2FlagEndStream != 0
		} else {
			s.resp.write(p)
			s.respEnd = s.respEnd || flags&h2FlagEndStream != 0
		}
	case h2Headers, h2PushPromise:
		p, err := unpad(flags, p)
		if err != nil {
			return err
		}
		if typ == h2Headers && flags&h2FlagPriority != 0 {
			if len(p) < 5 {
				return errors.New("keylog: short h2 priority")
			}
			p = p[5:]
		}
		if typ == h2PushPromise {
			if len(p) < 4 {
				return errors.New("keylog: short PUSH_PROMISE")
			}
			p = p[4:]
		}
		if len(p) > maxH2Block {
			return errors.New("keylog: HTTP/2 header block too large")
		}
		sd.block = append(sd.block[:0], p...)
		sd.blockSID, sd.blockEnd, sd.push = sid, flags&h2FlagEndStream != 0, typ == h2PushPromise
		if flags&h2FlagEndHeaders != 0 {
			return c.headers(d, sd)
		}
	case h2Continuation:
		if len(sd.block)+len(p) > maxH2Block {
			return errors.New("keylog: HTTP/2 header block too large")
		}
		sd.block = append(sd.block, p...)
		if flags&h2FlagEndHeaders != 0 {
			return c.headers(d, sd)
		}
	case h2RstStream:
		c.finish(sid, false)
		return nil
	default:
		return nil // SETTINGS, PING, GOAWAY, WINDOW_UPDATE, PRIORITY
	}
	if s := c.streams[sid]; s != nil && s.reqEnd && s.respEnd {
		c.finish(sid, true)
	}
	return nil
}

func (c *h2Conn) headers(d Dir, sd *h2Side) error {
	fields, err := sd.decode()
	if err != nil {
		return err
	}
	if sd.push {
		return nil
	}
	sid := sd.blockSID
	s, err := c.stream(sid)
	if err != nil || s == nil {
		return err // s == nil: a pushed stream
	}
	n := 0
	for _, f := range fields {
		n += int(f.Size())
	}
	if err := c.bud.addHeaders(n); err != nil {
		return err
	}
	s.meta += n
	if d == ClientToServer {
		for _, f := range fields {
			switch f.Name {
			case ":method":
				s.t.Method = f.Value
			case ":path":
				s.t.URI = f.Value
			case ":authority":
				s.t.Host = f.Value
			case ":scheme":
			default:
				s.t.RequestHeaders.Add(f.Name, f.Value)
			}
		}
		if s.t.Host == "" {
			s.t.Host = s.t.RequestHeaders.Get("host")
		}
		s.reqEnd = s.reqEnd || sd.blockEnd
	} else {
		status := 0
		for _, f := range fields {
			if f.Name == ":status" {
				status, _ = strconv.Atoi(f.Value)
			}
		}
		if status >= 100 && status < 200 {
			return nil // informational; the final response follows
		}
		if !s.gotResp {
			s.t.Status, s.gotResp = status, true
		}
		for _, f := range fields {
			if f.Name != ":status" {
				s.t.ResponseHeaders.Add(f.Name, f.Value)
			}
		}
		s.respEnd = s.respEnd || sd.blockEnd
	}
	if s.reqEnd && s.respEnd {
		c.finish(sid, true)
	}
	return nil
}

// --- HTTP/1.1 -----------------------------------------------------------------
//
// Incremental: a message head is parsed once, then its body is consumed as
// bytes arrive (Content-Length, chunked, or until the connection closes),
// so a long response costs O(bytes), not a re-parse per chunk.

// Bounds: a message head, a chunk-size or trailer line, the bytes held
// while they cannot be parsed yet (server bytes before their request), and
// the complete requests waiting for their response (pipelined, or a client
// direction decrypted ahead of the server's).
const (
	maxH1Head    = 64 << 10
	maxH1Line    = 4 << 10
	maxH1Pending = 8 << 20
	maxH1Waiting = 128
)

var errH1 = errors.New("keylog: malformed HTTP/1.1 message")

const (
	bodyNone = iota
	bodyLength
	bodyChunked
	bodyClose // runs to the connection's end
)

const (
	chunkSize = iota
	chunkData
	chunkCRLF
	chunkTrailer
)

// h1Body reads one message body as bytes arrive.
type h1Body struct {
	mode      int
	state     int // chunked framing state
	remaining int64
	b         body
}

// consume takes body bytes from buf. It returns how many it used and
// whether the body is complete.
func (h *h1Body) consume(buf []byte) (int, bool, error) {
	switch h.mode {
	case bodyNone:
		return 0, true, nil
	case bodyLength:
		n := int(min(int64(len(buf)), h.remaining))
		h.b.write(buf[:n])
		h.remaining -= int64(n)
		return n, h.remaining == 0, nil
	case bodyClose:
		h.b.write(buf)
		return len(buf), false, nil
	}
	used := 0
	for {
		rest := buf[used:]
		switch h.state {
		case chunkSize, chunkTrailer:
			i := bytes.IndexByte(rest, '\n')
			if i < 0 {
				if len(rest) > maxH1Line {
					return used, false, errH1
				}
				return used, false, nil
			}
			line := bytes.TrimRight(rest[:i], "\r")
			used += i + 1
			if h.state == chunkTrailer {
				if len(line) == 0 {
					return used, true, nil
				}
				continue // trailer fields are not kept
			}
			if j := bytes.IndexByte(line, ';'); j >= 0 {
				line = line[:j] // chunk extensions
			}
			n, err := strconv.ParseInt(string(bytes.TrimSpace(line)), 16, 64)
			if err != nil || n < 0 {
				return used, false, errH1
			}
			if n == 0 {
				h.state = chunkTrailer
			} else {
				h.remaining, h.state = n, chunkData
			}
		case chunkData:
			if len(rest) == 0 {
				return used, false, nil
			}
			n := int(min(int64(len(rest)), h.remaining))
			h.b.write(rest[:n])
			h.remaining -= int64(n)
			used += n
			if h.remaining == 0 {
				h.state = chunkCRLF
			}
		case chunkCRLF:
			i := bytes.IndexByte(rest, '\n')
			if i < 0 {
				if len(rest) > 1 {
					return used, false, errH1
				}
				return used, false, nil
			}
			if len(bytes.TrimRight(rest[:i], "\r")) != 0 {
				return used, false, errH1
			}
			used += i + 1
			h.state = chunkSize
		}
	}
}

// headEnd is the length of the message head at the start of buf (through
// the blank line), or -1 while it is incomplete.
func headEnd(buf []byte) int {
	end := -1
	if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
		end = i + 4
	}
	if i := bytes.Index(buf, []byte("\n\n")); i >= 0 && (end < 0 || i+2 < end) {
		end = i + 2
	}
	return end
}

// h1Req is one request and what it holds in the flow budget until its
// exchange ends.
type h1Req struct {
	t    *Txn
	body body // its request body
	meta int  // header bytes
}

type h1Conn struct {
	lim      Limits
	bud      *flowBudget
	cli, srv []byte
	req      *h1Req   // request whose body is being read
	reqBody  h1Body   //
	reqs     []*h1Req // complete requests waiting for their response
	resp     *h1Body
	done     []Txn
	upgraded bool
}

// end stops counting the exchange in the flow budget.
func (c *h1Conn) end(r *h1Req) {
	r.body.release()
	c.bud.releaseHeaders(r.meta)
	r.meta = 0
}

func (c *h1Conn) take() []Txn {
	out := c.done
	c.done = nil
	return out
}

func (c *h1Conn) feed(d Dir, data []byte) error {
	if c.upgraded {
		return nil // WebSocket or another protocol after 101
	}
	if d == ClientToServer {
		c.cli = append(c.cli, data...)
	} else {
		c.srv = append(c.srv, data...)
	}
	for {
		more, err := c.request()
		if err != nil {
			return err
		}
		if !more {
			break
		}
	}
	for {
		more, err := c.response()
		if err != nil {
			return err
		}
		if !more {
			break
		}
	}
	if len(c.srv) > maxH1Pending {
		return errors.New("keylog: HTTP/1.1 server bytes with no request to answer")
	}
	// Let large consumed buffers go.
	if len(c.cli) == 0 {
		c.cli = nil
	}
	if len(c.srv) == 0 {
		c.srv = nil
	}
	return nil
}

// request reads the next request (head, then body). It reports whether a
// request completed, so the caller tries the next one.
func (c *h1Conn) request() (bool, error) {
	if c.req == nil {
		if len(c.cli) == 0 {
			return false, nil
		}
		n := headEnd(c.cli)
		if n < 0 {
			if len(c.cli) > maxH1Head {
				return false, errH1
			}
			return false, nil
		}
		if len(c.reqs) >= maxH1Waiting {
			return false, errors.New("keylog: too many HTTP/1.1 requests waiting for a response")
		}
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(c.cli[:n])))
		if err != nil {
			return false, fmt.Errorf("keylog: HTTP/1.1 request: %w", err)
		}
		if err := c.bud.addHeaders(n + exchangeCost); err != nil {
			return false, err
		}
		c.cli = c.cli[n:]
		t := &Txn{Method: req.Method, Host: req.Host, URI: req.RequestURI, Proto: req.Proto, RequestHeaders: req.Header}
		c.req = &h1Req{t: t, meta: n + exchangeCost}
		c.reqBody = h1Body{b: body{headMax: c.lim.MaxRequestBody, tailMax: c.lim.RequestTail, bud: c.bud}}
		switch {
		case len(req.TransferEncoding) > 0:
			t.RequestHeaders.Set("Transfer-Encoding", strings.Join(req.TransferEncoding, ", "))
			c.reqBody.mode = bodyChunked
		case req.ContentLength > 0:
			c.reqBody.mode, c.reqBody.remaining = bodyLength, req.ContentLength
		}
	}
	n, end, err := c.reqBody.consume(c.cli)
	c.cli = c.cli[n:]
	if err != nil || !end {
		return false, err
	}
	r := c.req
	r.t.RequestBody, r.t.RequestBodyTail, r.t.RequestTruncated = c.reqBody.b.head, c.reqBody.b.tailBytes(), c.reqBody.b.cut
	r.body = c.reqBody.b // counted until the exchange ends
	c.reqBody = h1Body{}
	c.reqs = append(c.reqs, r)
	c.req = nil
	return true, nil
}

// response reads the response to the oldest waiting request. It reports
// whether a response (or an interim 1xx) completed.
func (c *h1Conn) response() (bool, error) {
	if len(c.reqs) == 0 {
		return false, nil
	}
	r := c.reqs[0]
	t := r.t
	if c.resp == nil {
		if len(c.srv) == 0 {
			return false, nil
		}
		n := headEnd(c.srv)
		if n < 0 {
			if len(c.srv) > maxH1Head {
				return false, errH1
			}
			return false, nil
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(c.srv[:n])), &http.Request{Method: t.Method})
		if err != nil {
			return false, fmt.Errorf("keylog: HTTP/1.1 response: %w", err)
		}
		c.srv = c.srv[n:]
		code := resp.StatusCode
		if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
			return true, nil // interim; the final response follows
		}
		if err := c.bud.addHeaders(n); err != nil {
			return false, err
		}
		r.meta += n
		t.Status, t.ResponseHeaders = code, resp.Header
		b := &h1Body{b: body{headMax: c.lim.MaxResponseBody, bud: c.bud}}
		switch {
		case t.Method == http.MethodHead || code == http.StatusSwitchingProtocols ||
			code == http.StatusNoContent || code == http.StatusNotModified:
			// no body, whatever the headers say
		case len(resp.TransferEncoding) > 0:
			t.ResponseHeaders.Set("Transfer-Encoding", strings.Join(resp.TransferEncoding, ", "))
			b.mode = bodyChunked
		case resp.ContentLength >= 0:
			b.mode, b.remaining = bodyLength, resp.ContentLength
		default:
			b.mode = bodyClose
		}
		c.resp = b
		c.upgraded = code == http.StatusSwitchingProtocols
	}
	n, end, err := c.resp.consume(c.srv)
	c.srv = c.srv[n:]
	if err != nil || !end {
		return false, err
	}
	c.finishResponse(true)
	return !c.upgraded, nil
}

func (c *h1Conn) finishResponse(complete bool) {
	r := c.reqs[0]
	c.reqs[0] = nil // the backing array must not keep it
	c.reqs = c.reqs[1:]
	t := r.t
	t.ResponseBody, t.ResponseTruncated = c.resp.b.head, c.resp.b.cut
	t.Complete = complete
	c.resp.b.release()
	c.end(r)
	c.resp = nil
	c.done = append(c.done, *t)
}

func (c *h1Conn) close() []Txn {
	if c.resp != nil && len(c.reqs) > 0 {
		// A body that runs to the connection's end is complete now; any
		// other body was cut.
		c.finishResponse(c.resp.mode == bodyClose)
	}
	for _, r := range c.reqs {
		c.end(r)
		c.done = append(c.done, *r.t)
	}
	c.reqs = nil
	if c.req != nil {
		t := c.req.t
		t.RequestBody, t.RequestBodyTail, t.RequestTruncated = c.reqBody.b.head, c.reqBody.b.tailBytes(), true
		c.reqBody.b.release()
		c.end(c.req)
		c.done = append(c.done, *t)
		c.req = nil
	}
	return c.take()
}
