package plainhttp

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/quic"
)

// step is one chunk of one direction (eof: the direction ends).
type step struct {
	dir  int
	data string
	eof  bool
}

func c2s(s string) step { return step{dir: ClientToServer, data: s} }
func s2c(s string) step { return step{dir: ServerToClient, data: s} }

var eofS2C = step{dir: ServerToClient, eof: true}

// run feeds the steps, cut into pieces of at most frag bytes (0: whole),
// then finishes the flow.
func run(t *testing.T, o Options, frag int, steps ...step) ([]Txn, StopReason, string) {
	t.Helper()
	var got []Txn
	o.Emit = func(tx Txn) { got = append(got, tx) }
	p := NewParser(o)
	at := time.Unix(1000, 0)
	for _, s := range steps {
		at = at.Add(time.Millisecond)
		if s.eof {
			p.EOF(s.dir, at)
			continue
		}
		b := []byte(s.data)
		for len(b) > 0 {
			n := len(b)
			if frag > 0 && n > frag {
				n = frag
			}
			p.Write(s.dir, b[:n], at)
			b = b[n:]
		}
	}
	r, d := p.Stopped()
	p.Finish(at.Add(time.Millisecond))
	return got, r, d
}

func bodiesOn(string) bool { return true }

func summary(txs []Txn) string {
	var b strings.Builder
	for _, tx := range txs {
		fmt.Fprintf(&b, "%s %s%s %d req=%q resp=%q|", tx.Method, tx.Host, tx.URI, tx.StatusCode, tx.RequestBody, tx.ResponseBody)
	}
	return b.String()
}

func TestParserTable(t *testing.T) {
	big := strings.Repeat("x", 70<<10)
	cases := []struct {
		name  string
		o     Options
		steps []step
		want  string
		stop  StopReason
	}{
		{
			name: "keep-alive",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("GET /a HTTP/1.1\r\nHost: ex.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"),
				c2s("POST /b HTTP/1.1\r\nHost: ex.test:80\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}"),
				s2c("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"),
			},
			want: `GET ex.test/a 200 req="" resp="hi"|POST ex.test/b 201 req="{\"a\":1}" resp=""|`,
		},
		{
			name: "pipelined",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("GET /1 HTTP/1.1\r\nHost: p.test\r\n\r\nGET /2 HTTP/1.1\r\nHost: p.test\r\n\r\nHEAD /3 HTTP/1.1\r\nHost: p.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\nbHTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"),
			},
			want: `GET p.test/1 200 req="" resp="a"|GET p.test/2 404 req="" resp="b"|HEAD p.test/3 200 req="" resp=""|`,
		},
		{
			name: "chunked with extensions and trailers",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("POST /up HTTP/1.1\r\nHost: c.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nwiki\r\n5\r\npedia\r\n0\r\nX-Trailer: yes\r\nX-Other: 2\r\n\r\n"),
				c2s("GET /next HTTP/1.1\r\nHost: c.test\r\n\r\n"),
				s2c("HTTP/1.1 204 No Content\r\n\r\n"),
			},
			want: `POST c.test/up 200 req="abc" resp="wikipedia"|GET c.test/next 204 req="" resp=""|`,
		},
		{
			name: "close-delimited HTTP/1.0",
			o:    Options{Bodies: bodiesOn, DefaultHost: "flow.test"},
			steps: []step{
				c2s("GET /old HTTP/1.0\r\n\r\n"),
				s2c("HTTP/1.0 200 OK\r\n\r\nall of "),
				s2c("it"),
				eofS2C,
			},
			want: `GET flow.test/old 200 req="" resp="all of it"|`,
		},
		{
			name: "304 and 204 have no body",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("GET /a HTTP/1.1\r\nHost: n.test\r\n\r\nGET /b HTTP/1.1\r\nHost: n.test\r\n\r\n"),
				s2c("HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"),
			},
			want: `GET n.test/a 304 req="" resp=""|GET n.test/b 204 req="" resp=""|`,
		},
		{
			name: "100-continue and 103",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("PUT /f HTTP/1.1\r\nHost: e.test\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"),
				s2c("HTTP/1.1 100 Continue\r\n\r\n"),
				c2s("data"),
				s2c("HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
			},
			want: `PUT e.test/f 200 req="data" resp="ok"|`,
		},
		{
			name: "websocket upgrade stops",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("GET /ws HTTP/1.1\r\nHost: w.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"),
				s2c("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x05hello"),
				c2s("\x81\x85garbage"),
			},
			want: `GET w.test/ws 101 req="" resp=""|`,
			stop: StopUpgrade,
		},
		{
			name: "upgrade refused reads on",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("GET /ws HTTP/1.1\r\nHost: w.test\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\nGET /2 HTTP/1.1\r\nHost: w.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nzHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\ny"),
			},
			want: `GET w.test/ws 200 req="" resp="z"|GET w.test/2 200 req="" resp="y"|`,
		},
		{
			name: "CONNECT tunnel stops",
			steps: []step{
				c2s("CONNECT tls.test:443 HTTP/1.1\r\nHost: tls.test:443\r\n\r\n"),
				s2c("HTTP/1.1 200 Connection established\r\n\r\n\x16\x03\x01"),
			},
			want: `CONNECT tls.testtls.test:443 200 req="" resp=""|`,
			stop: StopUpgrade,
		},
		{
			name:  "h2c preface",
			steps: []step{c2s("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")},
			stop:  StopH2C,
		},
		{
			name:  "garbage request",
			steps: []step{c2s("\x00\x01\x02 binary\r\nstuff\r\n\r\n")},
			stop:  StopMalformed,
		},
		{
			name: "garbage response",
			steps: []step{
				c2s("GET / HTTP/1.1\r\nHost: g.test\r\n\r\n"),
				s2c("SSH-2.0-OpenSSH\r\n"),
			},
			want: `GET g.test/ 0 req="" resp=""|`, // emitted at the stop
			stop: StopMalformed,
		},
		{
			name:  "bad chunk size",
			steps: []step{c2s("POST / HTTP/1.1\r\nHost: g.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")},
			want:  `POST g.test/ 0 req="" resp=""|`,
			stop:  StopMalformed,
		},
		{
			name:  "signed chunk size",
			steps: []step{c2s("POST / HTTP/1.1\r\nHost: g.test\r\nTransfer-Encoding: chunked\r\n\r\n-0\r\n\r\n")},
			want:  `POST g.test/ 0 req="" resp=""|`,
			stop:  StopMalformed,
		},
		{
			name: "chunk size with extension and spaces",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("POST / HTTP/1.1\r\nHost: g.test\r\nTransfer-Encoding: chunked\r\n\r\n3 ;x=1\r\nabc\r\n0\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
			},
			want: `POST g.test/ 200 req="abc" resp=""|`,
		},
		{
			name:  "header too large",
			steps: []step{c2s("GET / HTTP/1.1\r\nHost: h.test\r\nX-Big: " + big)},
			stop:  StopHeaderTooLarge,
		},
		{
			name:  "response without request",
			steps: []step{s2c("HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n")},
			stop:  StopUnsolicited, // not audited as a failure
		},
		{
			// A refusal that came before the request's
			// body ended left the request side waiting for good.
			name: "upgrade refused before the request body ended",
			steps: []step{
				c2s("POST /ws HTTP/1.1\r\nHost: w.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 4\r\n\r\nab"),
				s2c("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
				c2s("cd"),
				c2s("GET /next HTTP/1.1\r\nHost: w.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
			},
			want: `POST w.test/ws 400 req="" resp=""|GET w.test/next 200 req="" resp=""|`,
		},
		{
			name: "bodies off and content type gate",
			o:    Options{Bodies: func(h string) bool { return h == "on.test" }},
			steps: []step{
				c2s("POST /x HTTP/1.1\r\nHost: off.test\r\nContent-Length: 3\r\n\r\nabc"),
				s2c("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nno"),
				c2s("GET /img HTTP/1.1\r\nHost: on.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\n\r\nPNG"),
			},
			want: `POST off.test/x 200 req="" resp=""|GET on.test/img 200 req="" resp=""|`,
		},
		{
			name: "absolute-form and IPv6 host",
			steps: []step{
				c2s("GET http://abs.test:8080/p?q=1 HTTP/1.1\r\nHost: abs.test:8080\r\n\r\nGET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
			},
			want: `GET abs.test/p?q=1 200 req="" resp=""|GET ::1/ 200 req="" resp=""|`,
		},
		{
			name: "unanswered request at the end",
			steps: []step{
				c2s("GET /a HTTP/1.1\r\nHost: u.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
				c2s("GET /b HTTP/1.1\r\nHost: u.test\r\nAuthorization: Basic eDp5\r\n\r\n"),
				eofS2C,
			},
			want: `GET u.test/a 200 req="" resp=""|GET u.test/b 0 req="" resp=""|`,
		},
		{
			name: "response cut by the close",
			o:    Options{Bodies: bodiesOn},
			steps: []step{
				c2s("GET /a HTTP/1.1\r\nHost: u.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"),
				eofS2C,
			},
			want: `GET u.test/a 200 req="" resp="abc"|`,
		},
		{
			name: "leading empty lines",
			steps: []step{
				c2s("\r\n\r\nGET /a HTTP/1.1\r\nHost: l.test\r\n\r\n"),
				s2c("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
			},
			want: `GET l.test/a 200 req="" resp=""|`,
		},
	}
	for _, tc := range cases {
		for _, frag := range []int{0, 1, 7} {
			t.Run(fmt.Sprintf("%s/frag%d", tc.name, frag), func(t *testing.T) {
				got, stop, detail := run(t, tc.o, frag, tc.steps...)
				if s := summary(got); s != tc.want {
					t.Errorf("got  %s\nwant %s", s, tc.want)
				}
				if stop != tc.stop {
					t.Errorf("stop %q (%s), want %q", stop, detail, tc.stop)
				}
			})
		}
	}
}

func TestParserHeadersAndTimes(t *testing.T) {
	var got []Txn
	p := NewParser(Options{Emit: func(tx Txn) { got = append(got, tx) }})
	t0 := time.Unix(50, 0)
	p.Write(ClientToServer, []byte("GET /x HTTP/1.1\r\nHost: t.test\r\nCookie: a=b\r\n"), t0)
	p.Write(ClientToServer, []byte("\r\n"), t0.Add(time.Second))
	p.Write(ServerToClient, []byte("HTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\nContent-Length: 4\r\n\r\nab"), t0.Add(2*time.Second))
	p.Write(ServerToClient, []byte("cd"), t0.Add(5*time.Second))
	if len(got) != 1 {
		t.Fatalf("%d txns", len(got))
	}
	tx := got[0]
	if tx.Duration() != 5*time.Second || tx.Proto != "HTTP/1.1" || tx.ResponseBytes != 4 {
		t.Fatalf("duration %v proto %q bytes %d", tx.Duration(), tx.Proto, tx.ResponseBytes)
	}
	// Headers are as sent (redaction is the store's).
	if tx.RequestHeaders.Get("Cookie") != "a=b" || tx.ResponseHeaders.Get("Set-Cookie") != "s=1" || tx.RequestHeaders.Get("Host") != "" {
		t.Fatalf("headers %v / %v", tx.RequestHeaders, tx.ResponseHeaders)
	}
}

func TestParserBodyCapsAndTail(t *testing.T) {
	var got []Txn
	p := NewParser(Options{Bodies: bodiesOn, Emit: func(tx Txn) { got = append(got, tx) }})
	reqBody := bytes.Repeat([]byte("r"), 400<<10)
	copy(reqBody[len(reqBody)-5:], "TAIL!")
	respBody := bytes.Repeat([]byte("s"), 300<<10)
	at := time.Unix(1, 0)
	p.Write(ClientToServer, fmt.Appendf(nil, "POST / HTTP/1.1\r\nHost: b.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(reqBody)), at)
	for b := reqBody; len(b) > 0; b = b[min(len(b), 65536):] {
		p.Write(ClientToServer, b[:min(len(b), 65536)], at)
	}
	p.Write(ServerToClient, fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", len(respBody)), at)
	// The response body is kept to the cap; past it the caller may skip.
	p.Write(ServerToClient, respBody[:DefaultMaxBodyBytes], at)
	if to := p.SkipTo(ServerToClient); to == 0 {
		t.Fatal("full response sink: SkipTo 0")
	}
	p.Skip(ServerToClient, int64(len(respBody)-DefaultMaxBodyBytes), at)
	if len(got) != 1 {
		t.Fatalf("%d txns", len(got))
	}
	tx := got[0]
	if len(tx.RequestBody) != DefaultMaxBodyBytes || !tx.RequestBodyTruncated || len(tx.RequestBodyTail) != DefaultTailBytes || !bytes.HasSuffix(tx.RequestBodyTail, []byte("TAIL!")) {
		t.Fatalf("request body %d trunc %v tail %d", len(tx.RequestBody), tx.RequestBodyTruncated, len(tx.RequestBodyTail))
	}
	if len(tx.ResponseBody) != DefaultMaxBodyBytes || !tx.ResponseBodyTruncated || tx.ResponseBytes != int64(len(respBody)) {
		t.Fatalf("response body %d trunc %v bytes %d", len(tx.ResponseBody), tx.ResponseBodyTruncated, tx.ResponseBytes)
	}
}

// A body that is not kept may be skipped (counted, not copied); the next
// round trip still parses.
func TestParserSkip(t *testing.T) {
	var got []Txn
	p := NewParser(Options{Emit: func(tx Txn) { got = append(got, tx) }})
	at := time.Unix(1, 0)
	p.Write(ClientToServer, []byte("GET /big HTTP/1.1\r\nHost: s.test\r\n\r\n"), at)
	head := "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n"
	p.Write(ServerToClient, []byte(head+"abc"), at)
	to := p.SkipTo(ServerToClient)
	if want := int64(len(head) + 1000000); to != want {
		t.Fatalf("SkipTo %d, want %d", to, want)
	}
	p.Skip(ServerToClient, 1000000-3, at)
	if p.SkipTo(ServerToClient) != 0 {
		t.Fatal("SkipTo after the body")
	}
	p.Write(ClientToServer, []byte("GET /chunked HTTP/1.1\r\nHost: s.test\r\n\r\n"), at)
	p.Write(ServerToClient, []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n"), at)
	p.Skip(ServerToClient, 16, at) // chunk data
	p.Write(ServerToClient, []byte("\r\n0\r\n\r\n"), at)
	// A close-delimited body can be skipped to the end.
	p.Write(ClientToServer, []byte("GET /close HTTP/1.1\r\nHost: s.test\r\n\r\n"), at)
	p.Write(ServerToClient, []byte("HTTP/1.1 200 OK\r\n\r\n"), at)
	if p.SkipTo(ServerToClient) <= 0 {
		t.Fatal("close-delimited: no skip")
	}
	p.Skip(ServerToClient, 5000, at)
	p.EOF(ServerToClient, at)
	if r, d := p.Stopped(); r != "" {
		t.Fatalf("stopped %s: %s", r, d)
	}
	if s := summary(got); s != `GET s.test/big 200 req="" resp=""|GET s.test/chunked 200 req="" resp=""|GET s.test/close 200 req="" resp=""|` {
		t.Fatal(s)
	}
	if got[0].ResponseBytes != 1000000 || got[1].ResponseBytes != 16 || got[2].ResponseBytes != 5000 {
		t.Fatalf("bytes %d %d %d", got[0].ResponseBytes, got[1].ResponseBytes, got[2].ResponseBytes)
	}
	// Skipping where nothing may be skipped stops parsing.
	p2 := NewParser(Options{})
	p2.Skip(ClientToServer, 1, at)
	if r, _ := p2.Stopped(); r != StopMalformed {
		t.Fatalf("out-of-step skip: %q", r)
	}
}

func TestParserPipelineCap(t *testing.T) {
	var reqs strings.Builder
	for i := 0; i <= DefaultMaxPending; i++ {
		fmt.Fprintf(&reqs, "GET /%d HTTP/1.1\r\nHost: p.test\r\n\r\n", i)
	}
	got, stop, _ := run(t, Options{}, 0, c2s(reqs.String()))
	if stop != StopPipeline {
		t.Fatalf("stop %q", stop)
	}
	// The requests read before the stop are kept.
	if len(got) != DefaultMaxPending || got[0].URI != "/0" || got[0].StatusCode != 0 {
		t.Fatalf("%d emitted: %s", len(got), summary(got))
	}
	if n := globalHeld.Load(); n != 0 {
		t.Fatalf("budget held %d after the stop", n)
	}
}

// A body cut by the end of the flow is marked truncated (it looked complete).
func TestParserCutBodies(t *testing.T) {
	for name, c := range map[string]struct {
		steps []step
		req   bool
	}{
		"response cut by EOF": {steps: []step{
			c2s("GET /a HTTP/1.1\r\nHost: u.test\r\n\r\n"),
			s2c("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"), eofS2C,
		}},
		"chunked response cut by Finish": {steps: []step{
			c2s("GET /a HTTP/1.1\r\nHost: u.test\r\n\r\n"),
			s2c("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc"),
		}},
		"close-delimited response without EOF": {steps: []step{
			c2s("GET /a HTTP/1.1\r\nHost: u.test\r\n\r\n"),
			s2c("HTTP/1.0 200 OK\r\n\r\nabc"),
		}},
		"request cut": {req: true, steps: []step{
			c2s("POST /a HTTP/1.1\r\nHost: u.test\r\nContent-Length: 10\r\n\r\nabc"),
		}},
	} {
		got, _, _ := run(t, Options{Bodies: bodiesOn}, 0, c.steps...)
		if len(got) != 1 {
			t.Fatalf("%s: %s", name, summary(got))
		}
		if tr := got[0].ResponseBodyTruncated; c.req {
			tr = got[0].RequestBodyTruncated
			if !tr {
				t.Errorf("%s: request not truncated", name)
			}
		} else if !tr {
			t.Errorf("%s: response not truncated", name)
		}
	}
	// A close-delimited response ended by EOF is complete.
	got, _, _ := run(t, Options{Bodies: bodiesOn}, 0,
		c2s("GET /a HTTP/1.1\r\nHost: u.test\r\n\r\n"), s2c("HTTP/1.0 200 OK\r\n\r\nabc"), eofS2C)
	if len(got) != 1 || got[0].ResponseBodyTruncated || string(got[0].ResponseBody) != "abc" {
		t.Fatalf("close-delimited: %+v", got)
	}
}

// Small chunks and a head fed byte by byte cost linear time (each chunk line copied the rest of the read, and the head was
// searched from its start at each byte).
func TestParserLinearCost(t *testing.T) {
	var chunks bytes.Buffer
	chunks.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
	for chunks.Len() < 4<<20 {
		chunks.WriteString("1\r\na\r\n")
	}
	chunks.WriteString("0\r\n\r\n")
	var n int
	p := NewParser(Options{Bodies: bodiesOn, Emit: func(tx Txn) { n++ }})
	at := time.Unix(1, 0)
	// Deferred: a failure below must still give the parsers' budget back,
	// or the next test finds it used (CI: TestParserMemoryBudget failed
	// with "backlog" after this test failed).
	defer p.Finish(at)
	start := time.Now()
	p.Write(ClientToServer, []byte("GET / HTTP/1.1\r\nHost: c.test\r\n\r\n"), at)
	b := chunks.Bytes()
	for len(b) > 0 {
		k := min(len(b), 64<<10)
		p.Write(ServerToClient, b[:k], at)
		b = b[k:]
	}
	head := "GET / HTTP/1.1\r\nHost: c.test\r\nX-Big: " + strings.Repeat("x", 60<<10) + "\r\n\r\n"
	for i := range len(head) {
		p.Write(ClientToServer, []byte{head[i]}, at)
	}
	if r, d := p.Stopped(); r != "" || n != 1 {
		t.Fatalf("stopped %q %s, %d emitted", r, d, n)
	}
	// Quadratic was seconds here; linear is tens of milliseconds. Under
	// -race the parser is several times slower (2.9 s on the CI runner), so
	// the bound there is wider; quadratic is still far above it.
	limit := 2 * time.Second
	if raceEnabled {
		limit = 20 * time.Second
	}
	if d := time.Since(start); d > limit {
		t.Fatalf("took %v (limit %v)", d, limit)
	}
}

// The parsers' memory budget: past it a body is cut and a new request
// stops its flow; everything is released after.
func TestParserMemoryBudget(t *testing.T) {
	if n := globalHeld.Load(); n != 0 {
		t.Fatalf("an earlier test left %d bytes of the parsers' budget in use", n)
	}
	old := GlobalMaxParserBytes
	GlobalMaxParserBytes = 1024
	defer func() { GlobalMaxParserBytes = old }()
	body := strings.Repeat("b", 2000)
	got, stop, _ := run(t, Options{Bodies: bodiesOn}, 0,
		c2s("GET /a HTTP/1.1\r\nHost: m.test\r\n\r\n"),
		s2c("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n"+body))
	if stop != "" || len(got) != 1 || !got[0].ResponseBodyTruncated || len(got[0].ResponseBody) != 0 {
		t.Fatalf("over budget body: %q %+v", stop, got)
	}
	_, stop, _ = run(t, Options{}, 0, c2s("GET /a HTTP/1.1\r\nHost: m.test\r\nX: "+strings.Repeat("h", 2000)+"\r\n\r\n"))
	if stop != StopBacklog {
		t.Fatalf("over budget head: %q", stop)
	}
	if n := globalHeld.Load(); n != 0 {
		t.Fatalf("budget held %d", n)
	}
}

func TestStopReasonFailure(t *testing.T) {
	for r, want := range map[StopReason]bool{
		StopUpgrade: false, StopH2C: false, StopUnsolicited: false, stopFinished: false, "": false,
		StopMalformed: true, StopHeaderTooLarge: true, StopPipeline: true, StopBacklog: true,
	} {
		if r.Failure() != want {
			t.Errorf("%q: %v", r, !want)
		}
	}
}

// The caps are the TLS capture's.
func TestCapsMatchTLSCapture(t *testing.T) {
	if DefaultMaxBodyBytes != quic.BodyCap || DefaultTailBytes != quic.TailCap {
		t.Fatalf("caps %d/%d, quic %d/%d", DefaultMaxBodyBytes, DefaultTailBytes, quic.BodyCap, quic.TailCap)
	}
}

func FuzzParser(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n"))
	f.Fuzz(func(_ *testing.T, req, resp []byte) {
		p := NewParser(Options{Bodies: bodiesOn, Emit: func(Txn) {}})
		at := time.Unix(1, 0)
		p.Write(ClientToServer, req, at)
		p.Write(ServerToClient, resp, at)
		if to := p.SkipTo(ServerToClient); to > 0 && to < 1<<40 {
			p.Skip(ServerToClient, 1, at)
		}
		p.EOF(ServerToClient, at)
		p.Finish(at)
	})
}
