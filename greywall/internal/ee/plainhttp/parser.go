// Package plainhttp reads HTTP/1.x round trips from a copy of a relayed,
// unencrypted TCP flow. The relay is never
// touched: it hands this package copies of both directions (Tap.Feed),
// and a goroutine per flow parses them with bounded memory. On anything
// that is not HTTP/1.x (an Upgrade, CONNECT, an h2c preface, a framing
// error, a backlog) parsing stops and the bytes keep flowing.
//
// Shared by the macOS core (ee/darwin/core) and netcap (Linux).
package plainhttp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Directions of a flow.
const (
	ClientToServer = 0
	ServerToClient = 1
)

// Limits. The body caps mirror the TLS MITM's (greyproxy mitm
// DefaultMaxBodyBytes / DefaultTailBodyBytes, quic.BodyCap / quic.TailCap),
// so a plain row holds what a decrypted one would.
const (
	DefaultMaxHeaderBytes = 64 << 10
	DefaultMaxBodyBytes   = 256 << 10
	DefaultTailBytes      = 128 << 10
	// DefaultMaxPending bounds pipelined requests that wait for a response.
	DefaultMaxPending = 16
	// maxChunkLine bounds a chunk-size line (with extensions).
	maxChunkLine = 4096
)

// GlobalMaxParserBytes bounds what all parsers hold together: the heads of
// requests waiting for a response and the kept bodies (the queue of unread
// bytes has its own bound, GlobalMaxQueueBytes). Past it a new request
// stops its flow's parsing (backlog) and a body is cut (truncated).
var GlobalMaxParserBytes int64 = 32 << 20

var globalHeld atomic.Int64

// hold reserves n bytes of the parsers' budget; false when it is spent.
func hold(n int64) bool {
	if globalHeld.Add(n) > GlobalMaxParserBytes {
		globalHeld.Add(-n)
		return false
	}
	return true
}

// DefaultContentTypes gate captured bodies, as the TLS capture's allowlist
// (netcap captureContentTypes, the macOS engine config).
var DefaultContentTypes = []string{
	"text/", "application/json",
	"application/proto", "application/connect+proto", "application/grpc",
}

// StopReason says why parsing stopped.
type StopReason string

const (
	// StopUpgrade: the flow switched protocols (101, a CONNECT tunnel); the
	// request that switched it was emitted. Not a capture failure.
	StopUpgrade StopReason = "upgrade"
	// StopH2C: an HTTP/2 prior-knowledge preface. Not a capture failure.
	StopH2C StopReason = "h2c"
	// StopMalformed: bytes that are not HTTP/1.x framing.
	StopMalformed StopReason = "malformed"
	// StopHeaderTooLarge: a header block over the cap.
	StopHeaderTooLarge StopReason = "header_too_large"
	// StopPipeline: too many requests waiting for a response.
	StopPipeline StopReason = "pipeline"
	// StopBacklog: the parser fell behind the relay (Tap), or all parsers
	// hold their memory budget.
	StopBacklog StopReason = "backlog"
	// StopUnsolicited: a response with no request (a server's 408 on an
	// idle keep-alive connection). Not a capture failure.
	StopUnsolicited StopReason = "unsolicited"
	// StopFailed: the parser panicked on the flow's bytes; the panic was
	// recovered and parsing stopped.
	StopFailed StopReason = "failed"
	// stopFinished: the flow ended (Finish).
	stopFinished StopReason = "finished"
)

// Failure reports whether a stop means requests went unrecorded for a
// reason the capture audit should show.
func (r StopReason) Failure() bool {
	switch r {
	case "", StopUpgrade, StopH2C, StopUnsolicited, stopFinished:
		return false
	}
	return true
}

// Txn is one round trip.
type Txn struct {
	Method, Host, URI, Proto string
	// StatusCode is 0 when the flow ended before a response.
	StatusCode      int
	RequestHeaders  http.Header
	ResponseHeaders http.Header
	// Bodies only when Options.Bodies said so and the content type is
	// allowed; cut at MaxBodyBytes (as on the wire: chunked framing removed,
	// any Content-Encoding kept). Truncated also when the flow ended inside
	// the body or the parsers' memory budget was spent.
	RequestBody           []byte
	RequestBodyTruncated  bool
	RequestBodyTail       []byte
	ResponseBody          []byte
	ResponseBodyTruncated bool
	// RequestBytes / ResponseBytes are the body sizes seen (all of them,
	// kept or not).
	RequestBytes, ResponseBytes int64
	// Start is the first request byte, End the last response byte.
	Start, End time.Time
}

// Duration is Start to End (0 without a response).
func (t *Txn) Duration() time.Duration {
	if t.End.IsZero() || t.End.Before(t.Start) {
		return 0
	}
	return t.End.Sub(t.Start)
}

// NewRequestID returns a fresh 16-char hex id (the MITM sniffer's format).
func NewRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Options configure a Parser. Zero limits take the defaults.
type Options struct {
	MaxHeaderBytes, MaxBodyBytes, TailBytes, MaxPending int
	// ContentTypes allow bodies by Content-Type prefix (nil:
	// DefaultContentTypes; empty: any). A missing Content-Type is allowed,
	// as on the TLS path.
	ContentTypes []string
	// Bodies decides, at each request head, whether the round trip's
	// bodies are kept (nil: never).
	Bodies func(host string) bool
	// DefaultHost is used when a request names no host.
	DefaultHost string
	// Emit receives each round trip, in request order.
	Emit func(Txn)
}

func (o *Options) defaults() {
	if o.MaxHeaderBytes <= 0 {
		o.MaxHeaderBytes = DefaultMaxHeaderBytes
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if o.TailBytes <= 0 {
		o.TailBytes = DefaultTailBytes
	}
	if o.MaxPending <= 0 {
		o.MaxPending = DefaultMaxPending
	}
	if o.ContentTypes == nil {
		o.ContentTypes = DefaultContentTypes
	}
}

type state int

const (
	stHead      state = iota // a request or response head
	stFixed                  // a Content-Length body
	stChunkSize              // a chunk-size line
	stChunkData              // chunk data
	stChunkEnd               // the CRLF after chunk data
	stTrailer                // trailer lines, up to the empty line
	stClose                  // a response body delimited by the close
	stWait                   // request side: a switch (Upgrade, CONNECT) waits for its response
)

// txn is a round trip in progress.
type txn struct {
	Txn
	bodies            bool
	connect, upgrade  bool
	head              bool // a HEAD request
	reqDone, respDone bool
	respStarted       bool
	reqSink, respSink *sink
	reqCut, respCut   bool  // the flow ended inside the body
	held              int64 // head bytes held in the budget
}

// side is one direction's parse state.
type side struct {
	dir       int
	off       int64 // stream offset of the next byte
	buf       []byte
	st        state
	remaining int64
	cur       *txn
	sink      *sink
	headAt    time.Time // the time of the head's first byte
	lastAt    time.Time
	lineBytes int // trailer bytes so far
	scan      int // buf bytes already searched for the end of a line or head
	eof       bool
}

// Parser is the synchronous HTTP/1.x state machine of one flow. Not safe
// for concurrent use (Tap serializes it).
type Parser struct {
	o       Options
	sides   [2]side
	pending []*txn
	stop    StopReason
	detail  string
}

// NewParser returns a parser for one flow.
func NewParser(o Options) *Parser {
	o.defaults()
	p := &Parser{o: o}
	p.sides[ClientToServer].dir = ClientToServer
	p.sides[ServerToClient].dir = ServerToClient
	return p
}

// Stopped returns why parsing stopped ("" while it runs).
func (p *Parser) Stopped() (StopReason, string) { return p.stop, p.detail }

// halt stops parsing. The requests read so far are emitted as they are
// (status 0 without a response), and the memory is released.
func (p *Parser) halt(r StopReason, detail string) {
	if p.stop != "" {
		return
	}
	p.stop, p.detail = r, detail
	for i := range p.sides {
		s := &p.sides[i]
		if t := s.cur; t != nil {
			if s.dir == ClientToServer {
				t.reqCut = true
			} else {
				t.respCut = true
			}
		}
		s.buf, s.scan, s.cur, s.sink = nil, 0, nil, nil
	}
	for _, t := range p.pending {
		t.reqDone, t.respDone = true, true
	}
	p.flush()
}

// Write parses data of one direction, seen at at.
func (p *Parser) Write(dir int, data []byte, at time.Time) {
	s := &p.sides[dir]
	for len(data) > 0 && p.stop == "" {
		s.lastAt = at
		if s.lineState() {
			if len(s.buf) == 0 && s.st == stHead {
				s.headAt = at
			}
			// Lines are read from data in place; only an incomplete one is
			// kept (copying the rest of data at each chunk
			// line made small chunks quadratic).
			owned := len(s.buf) > 0
			if owned {
				s.buf = append(s.buf, data...)
			} else {
				s.buf = data
			}
			data = p.lines(s, at)
			if !owned && len(s.buf) > 0 {
				s.buf = append([]byte(nil), s.buf...)
			}
			continue
		}
		n := p.body(s, data, int64(len(data)), at)
		data = data[n:]
	}
}

// Skip accounts n bytes of one direction that the caller did not copy: it
// may skip only bytes SkipTo allowed.
func (p *Parser) Skip(dir int, n int64, at time.Time) {
	s := &p.sides[dir]
	for n > 0 && p.stop == "" {
		if !s.skippable() {
			p.halt(StopMalformed, "skip out of step")
			return
		}
		s.lastAt = at
		n -= p.body(s, nil, n, at)
	}
}

// SkipTo is the stream offset up to which the caller may skip the bytes of
// dir (call Skip instead of Write): a body that is not kept, or kept up to
// the cap without a tail. 0 when nothing may be skipped.
func (p *Parser) SkipTo(dir int) int64 {
	s := &p.sides[dir]
	if p.stop != "" || !s.skippable() {
		return 0
	}
	if s.st == stClose {
		return math.MaxInt64
	}
	return s.off + s.remaining
}

func (s *side) lineState() bool {
	switch s.st {
	case stHead, stChunkSize, stChunkEnd, stTrailer, stWait:
		return true
	}
	return false
}

func (s *side) skippable() bool {
	switch s.st {
	case stFixed, stChunkData, stClose:
		return s.sink == nil || s.sink.full()
	}
	return false
}

// EOF marks the end of one direction.
func (p *Parser) EOF(dir int, at time.Time) {
	if p.stop != "" {
		return
	}
	s := &p.sides[dir]
	s.eof = true
	if dir != ServerToClient || s.cur == nil {
		return
	}
	// A close-delimited response ends here; any other body was cut.
	if s.st != stClose {
		s.cur.respCut = true
	}
	p.endResponse(s, at)
}

// Finish ends the flow: a response in progress is cut where it is, and
// requests still waiting are emitted without a response.
func (p *Parser) Finish(at time.Time) {
	if p.stop != "" {
		return
	}
	if s := &p.sides[ServerToClient]; s.cur != nil {
		s.cur.respCut = true // no clean end of the response (EOF ends one)
		p.endResponse(s, at)
	}
	if s := &p.sides[ClientToServer]; s.cur != nil && !s.cur.reqDone {
		s.cur.reqCut = true
	}
	for _, t := range p.pending {
		t.reqDone, t.respDone = true, true
	}
	p.flush()
	p.halt(stopFinished, "")
}

// lines parses the head / chunk-line states from s.buf. It returns the
// bytes past them that belong to a body (nil when it needs more or
// stopped).
func (p *Parser) lines(s *side, at time.Time) []byte {
	for p.stop == "" && len(s.buf) > 0 {
		switch s.st {
		case stWait:
			if len(s.buf) > p.o.MaxHeaderBytes {
				p.halt(StopBacklog, "bytes after a protocol switch request")
			}
			return nil
		case stHead:
			if !p.head(s, at) {
				return nil
			}
		case stChunkSize, stChunkEnd, stTrailer:
			if !p.chunkLine(s, at) {
				return nil
			}
		default:
			rest := s.buf
			s.buf = nil
			return rest
		}
	}
	return nil
}

// headEnd returns the length of the head at the start of b (through the
// empty line that ends it), or -1 and the offset of the incomplete line to
// search from next time. b does not start with an empty line; from is the
// start of a line.
func headEnd(b []byte, from int) (n, next int) {
	for i := from; i < len(b); {
		j := bytes.IndexByte(b[i:], '\n')
		if j < 0 {
			return -1, i
		}
		line := b[i : i+j]
		i += j + 1
		if len(line) == 0 || (len(line) == 1 && line[0] == '\r') {
			return i, 0
		}
	}
	return -1, len(b)
}

// head parses one request or response head from s.buf; false when it needs
// more bytes or stopped.
func (p *Parser) head(s *side, at time.Time) bool {
	if s.scan == 0 {
		// Empty lines before a request line are allowed (RFC 9112 §2.2).
		for len(s.buf) > 0 && (s.buf[0] == '\r' || s.buf[0] == '\n') {
			s.buf = s.buf[1:]
			s.off++
		}
		if len(s.buf) == 0 {
			return false
		}
		// The first line, once (scan > 0: it was complete and checked).
		if nl := bytes.IndexByte(s.buf, '\n'); nl >= 0 {
			if r, why := checkFirstLine(s.dir, s.buf[:nl]); r != "" {
				p.halt(r, why)
				return false
			}
		}
	}
	n, next := headEnd(s.buf, s.scan)
	s.scan = next
	if n < 0 {
		if len(s.buf) > p.o.MaxHeaderBytes {
			p.halt(StopHeaderTooLarge, "header block over "+strconv.Itoa(p.o.MaxHeaderBytes)+" bytes")
		}
		return false
	}
	if n > p.o.MaxHeaderBytes {
		p.halt(StopHeaderTooLarge, "header block over "+strconv.Itoa(p.o.MaxHeaderBytes)+" bytes")
		return false
	}
	headBytes := s.buf[:n]
	s.buf, s.scan = s.buf[n:], 0
	s.off += int64(n)
	if s.dir == ClientToServer {
		p.request(s, headBytes, at)
	} else {
		p.response(s, headBytes, at)
	}
	if len(s.buf) == 0 {
		s.buf = nil
	}
	return p.stop == ""
}

// checkFirstLine rejects a request or status line early (before the whole
// head is buffered).
func checkFirstLine(dir int, line []byte) (StopReason, string) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if dir == ClientToServer {
		if bytes.HasPrefix(line, []byte("PRI * HTTP/2")) {
			return StopH2C, "HTTP/2 preface"
		}
		sp := bytes.IndexByte(line, ' ')
		last := bytes.LastIndexByte(line, ' ')
		if sp <= 0 || last == sp || !isToken(line[:sp]) || !bytes.HasPrefix(line[last+1:], []byte("HTTP/1.")) {
			return StopMalformed, "not an HTTP/1.x request line"
		}
		return "", ""
	}
	if !bytes.HasPrefix(line, []byte("HTTP/1.")) {
		return StopMalformed, "not an HTTP/1.x status line"
	}
	return "", ""
}

func isToken(b []byte) bool {
	for _, c := range b {
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),/:;<=>?@[\]{}`, c) >= 0 {
			return false
		}
	}
	return len(b) > 0
}

func (p *Parser) request(s *side, head []byte, at time.Time) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		p.halt(StopMalformed, "request: "+err.Error())
		return
	}
	if req.ProtoMajor != 1 {
		p.halt(StopMalformed, "request: "+req.Proto)
		return
	}
	if len(p.pending) >= p.o.MaxPending {
		p.halt(StopPipeline, strconv.Itoa(len(p.pending))+" requests without a response")
		return
	}
	if !hold(int64(len(head))) {
		p.halt(StopBacklog, "all parsers' memory at the limit")
		return
	}
	host, uri := req.Host, req.RequestURI
	if req.URL != nil && req.URL.IsAbs() {
		host, uri = req.URL.Host, req.URL.RequestURI()
	}
	host = stripPort(host)
	if host == "" {
		host = p.o.DefaultHost
	}
	t := &txn{Txn: Txn{
		Method: req.Method, Host: host, URI: uri, Proto: req.Proto,
		RequestHeaders: req.Header, Start: s.headAt,
	}, held: int64(len(head))}
	if t.Start.IsZero() {
		t.Start = at
	}
	t.connect = req.Method == http.MethodConnect
	t.upgrade = req.Header.Get("Upgrade") != "" && headerHasToken(req.Header, "Connection", "upgrade")
	t.head = req.Method == http.MethodHead
	t.bodies = p.o.Bodies != nil && p.o.Bodies(host)
	p.pending = append(p.pending, t)
	s.cur = t
	if t.bodies && contentTypeAllowed(req.Header.Get("Content-Type"), p.o.ContentTypes) {
		s.sink = &sink{max: p.o.MaxBodyBytes, tailMax: p.o.TailBytes, tail: true}
		t.reqSink = s.sink
	} else {
		s.sink = nil
	}
	switch {
	case chunked(req.TransferEncoding):
		s.st = stChunkSize
	case req.ContentLength > 0:
		s.st, s.remaining = stFixed, req.ContentLength
	default:
		p.endRequest(s)
	}
}

func (p *Parser) response(s *side, head []byte, at time.Time) {
	var t *txn
	for _, c := range p.pending {
		if !c.respStarted {
			t = c
			break
		}
	}
	method := http.MethodGet
	if t != nil {
		method = t.Method
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(head)), &http.Request{Method: method})
	if err != nil {
		p.halt(StopMalformed, "response: "+err.Error())
		return
	}
	if resp.ProtoMajor != 1 {
		p.halt(StopMalformed, "response: "+resp.Proto)
		return
	}
	code := resp.StatusCode
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		return // interim (100 Continue, 103 Early Hints): the final one follows
	}
	if t == nil {
		p.halt(StopUnsolicited, "response without a request: "+resp.Status)
		return
	}
	t.respStarted = true
	t.StatusCode, t.ResponseHeaders = code, resp.Header
	t.End = at
	s.cur = t
	s.sink = nil
	if t.bodies && contentTypeAllowed(resp.Header.Get("Content-Type"), p.o.ContentTypes) {
		s.sink = &sink{max: p.o.MaxBodyBytes}
		t.respSink = s.sink
	}
	switch {
	case code == http.StatusSwitchingProtocols, t.connect && code/100 == 2:
		// The flow is no longer HTTP/1.x: emit the request that switched
		// it, and stop.
		t.reqDone, t.respDone = true, true
		p.flush()
		p.halt(StopUpgrade, resp.Status)
		return
	case t.head, code == http.StatusNoContent, code == http.StatusNotModified:
		p.endResponse(s, at)
	case chunked(resp.TransferEncoding):
		s.st = stChunkSize
	case resp.ContentLength >= 0:
		if resp.ContentLength == 0 {
			p.endResponse(s, at)
			return
		}
		s.st, s.remaining = stFixed, resp.ContentLength
	default:
		s.st = stClose
	}
}

// body consumes up to n bytes of a body state (data, or skipped when data
// is nil) and returns how many it took.
func (p *Parser) body(s *side, data []byte, n int64, at time.Time) int64 {
	take := n
	if s.st != stClose && take > s.remaining {
		take = s.remaining
	}
	if s.sink != nil {
		if data != nil {
			s.sink.write(data[:take])
		} else {
			s.sink.total += take
		}
	}
	if t := s.cur; t != nil {
		if s.dir == ClientToServer {
			t.RequestBytes += take
		} else {
			t.ResponseBytes += take
			t.End = at
		}
	}
	s.off += take
	if s.st == stClose {
		return take
	}
	s.remaining -= take
	if s.remaining == 0 {
		switch s.st {
		case stChunkData:
			s.st = stChunkEnd
		case stFixed:
			p.endBody(s, at)
		}
	}
	return take
}

// chunkLine parses one chunk-size, chunk-end or trailer line from s.buf.
func (p *Parser) chunkLine(s *side, at time.Time) bool {
	nl := bytes.IndexByte(s.buf[s.scan:], '\n')
	if nl >= 0 {
		nl += s.scan
	}
	if nl < 0 {
		s.scan = len(s.buf)
		switch {
		case s.st == stTrailer && s.lineBytes+len(s.buf) > p.o.MaxHeaderBytes:
			p.halt(StopHeaderTooLarge, "trailers over the header cap")
		case s.st != stTrailer && len(s.buf) > maxChunkLine:
			p.halt(StopMalformed, "chunk line too long")
		}
		return false
	}
	line := bytes.TrimSuffix(s.buf[:nl], []byte("\r"))
	s.buf, s.scan = s.buf[nl+1:], 0
	s.off += int64(nl + 1)
	switch s.st {
	case stChunkSize:
		if i := bytes.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		size, ok := chunkSize(bytes.TrimRight(line, " \t"))
		if !ok {
			p.halt(StopMalformed, "bad chunk size")
			return false
		}
		if size == 0 {
			s.st, s.lineBytes = stTrailer, 0
			return true
		}
		s.st, s.remaining = stChunkData, size
	case stChunkEnd:
		if len(line) != 0 {
			p.halt(StopMalformed, "no CRLF after chunk data")
			return false
		}
		s.st = stChunkSize
	case stTrailer:
		if len(line) != 0 {
			s.lineBytes += nl + 1 // trailers are read and dropped
			if s.lineBytes > p.o.MaxHeaderBytes {
				p.halt(StopHeaderTooLarge, "trailers over the header cap")
				return false
			}
			return true
		}
		p.endBody(s, at)
	}
	if len(s.buf) == 0 {
		s.buf = nil
	}
	return true
}

// endBody ends the current body of s.
func (p *Parser) endBody(s *side, at time.Time) {
	if s.dir == ClientToServer {
		p.endRequest(s)
	} else {
		p.endResponse(s, at)
	}
}

func (p *Parser) endRequest(s *side) {
	t := s.cur
	s.cur, s.sink, s.remaining = nil, nil, 0
	s.st = stHead
	if t == nil {
		return
	}
	t.reqDone = true
	if (t.connect || t.upgrade) && !t.respDone {
		// What follows depends on the response (a refusal
		// that came before the request's body ended left the side waiting).
		s.st = stWait
	}
	p.flush()
}

func (p *Parser) endResponse(s *side, at time.Time) {
	t := s.cur
	s.cur, s.sink, s.remaining = nil, nil, 0
	s.st = stHead
	if t == nil {
		return
	}
	if t.End.IsZero() {
		t.End = at
	}
	t.respDone = true
	if t.connect || t.upgrade {
		// The switch was refused: the request side reads on.
		if r := &p.sides[ClientToServer]; r.st == stWait {
			r.st = stHead
			if len(r.buf) > 0 {
				buf := r.buf
				r.buf, r.scan = nil, 0
				p.flush()
				p.Write(ClientToServer, buf, r.lastAt)
				return
			}
		}
	}
	p.flush()
}

// flush emits the finished round trips at the front, in request order.
func (p *Parser) flush() {
	for len(p.pending) > 0 && p.pending[0].reqDone && p.pending[0].respDone {
		t := p.pending[0]
		p.pending = p.pending[1:]
		if p.o.Emit != nil {
			p.o.Emit(t.finish())
		}
	}
	if len(p.pending) == 0 {
		p.pending = nil
	}
}

// abandon drops what the parser holds without emitting it and gives its
// bytes back to the parsers' budget. The Tap calls it after a recovered
// panic, where emitting (halt) could panic again. Releasing twice is safe.
func (p *Parser) abandon() {
	drop := func(t *txn) {
		if t == nil {
			return
		}
		globalHeld.Add(-t.held)
		t.held = 0
		if t.reqSink != nil {
			t.reqSink.release()
		}
		if t.respSink != nil {
			t.respSink.release()
		}
	}
	for _, t := range p.pending {
		drop(t)
	}
	for i := range p.sides {
		s := &p.sides[i]
		drop(s.cur)
		if s.sink != nil {
			s.sink.release()
		}
		s.buf, s.scan, s.cur, s.sink = nil, 0, nil, nil
	}
	p.pending = nil
	if p.stop == "" {
		p.stop = StopFailed
	}
}

// finish is the round trip as emitted; it releases the budget.
func (t *txn) finish() Txn {
	out := t.Txn
	globalHeld.Add(-t.held)
	t.held = 0
	if k := t.reqSink; k != nil {
		out.RequestBody, out.RequestBodyTruncated = k.body()
		if out.RequestBodyTruncated && identity(t.RequestHeaders) && !k.over {
			out.RequestBodyTail = k.tailBytes()
		}
		out.RequestBodyTruncated = out.RequestBodyTruncated || t.reqCut || k.over
		k.release()
	}
	if k := t.respSink; k != nil {
		out.ResponseBody, out.ResponseBodyTruncated = k.body()
		out.ResponseBodyTruncated = out.ResponseBodyTruncated || t.respCut || k.over
		k.release()
	}
	if !t.respStarted {
		out.End = time.Time{}
	}
	return out
}

// chunkSize parses a chunk-size: hex digits only (ParseInt took "-0" and "+5", which let a client and server move the
// parser off the real framing).
func chunkSize(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 13 { // 13 hex digits: under 1<<52
		return 0, false
	}
	var n int64
	for _, c := range b {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		n = n<<4 | int64(d)
	}
	return n, n <= 1<<52
}

func identity(h http.Header) bool {
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	return enc == "" || enc == "identity"
}

func chunked(te []string) bool {
	return len(te) > 0 && strings.EqualFold(te[len(te)-1], "chunked")
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, f := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(f), token) {
				return true
			}
		}
	}
	return false
}

// stripPort drops a :port, keeping IPv6 literals bare.
func stripPort(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
		return h
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[:i], ":") {
		return h[:i]
	}
	return h
}

// contentTypeAllowed matches ct against the allowlist (case-insensitive
// prefixes); an empty allowlist or a missing Content-Type allows the body,
// as the TLS capture does.
func contentTypeAllowed(ct string, allow []string) bool {
	if len(allow) == 0 {
		return true
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return true
	}
	for _, a := range allow {
		if strings.HasPrefix(ct, strings.ToLower(a)) {
			return true
		}
	}
	return false
}

// sink keeps the head of a body up to max bytes and, with tail, a rolling
// tail of up to tailMax bytes past it.
// The bytes it keeps are held in the parsers' budget; past the budget it
// keeps no more (over).
type sink struct {
	max, tailMax int
	tail         bool
	head         []byte
	ring         []byte
	ringPos      int
	ringN        int
	total        int64
	held         int64
	over         bool
}

func (k *sink) full() bool { return (len(k.head) >= k.max || k.over) && !k.tail }

func (k *sink) write(b []byte) {
	k.total += int64(len(b))
	if room := k.max - len(k.head); room > 0 && !k.over {
		n := min(room, len(b))
		if hold(int64(n)) {
			k.held += int64(n)
			k.head = append(k.head, b[:n]...)
		} else {
			k.over, k.tail = true, false
		}
		b = b[n:]
	}
	if !k.tail || len(b) == 0 {
		return
	}
	if k.ring == nil {
		if !hold(int64(k.tailMax)) {
			k.over, k.tail = true, false
			return
		}
		k.held += int64(k.tailMax)
		k.ring = make([]byte, k.tailMax)
	}
	if len(b) >= k.tailMax {
		copy(k.ring, b[len(b)-k.tailMax:])
		k.ringPos, k.ringN = 0, k.tailMax
		return
	}
	n := copy(k.ring[k.ringPos:], b)
	copy(k.ring, b[n:])
	k.ringPos = (k.ringPos + len(b)) % k.tailMax
	k.ringN = min(k.ringN+len(b), k.tailMax)
}

// release returns the held bytes to the budget (the emitted Txn keeps the
// body).
func (k *sink) release() {
	globalHeld.Add(-k.held)
	k.held = 0
}

func (k *sink) body() ([]byte, bool) {
	if len(k.head) == 0 {
		return nil, false
	}
	return k.head, k.total > int64(k.max)
}

// tailBytes returns the final min(tailMax, total) bytes, topped up from the
// end of the head when the ring holds fewer (as quic.CaptureSink.Tail).
func (k *sink) tailBytes() []byte {
	if k.total <= int64(k.max) {
		return nil
	}
	fromHead := min(k.tailMax-k.ringN, len(k.head))
	out := make([]byte, 0, fromHead+k.ringN)
	out = append(out, k.head[len(k.head)-fromHead:]...)
	if k.ringN < k.tailMax {
		return append(out, k.ring[:k.ringN]...)
	}
	out = append(out, k.ring[k.ringPos:]...)
	return append(out, k.ring[:k.ringPos]...)
}
