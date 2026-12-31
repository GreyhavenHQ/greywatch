package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	tls_util "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/tls"
	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

// relay is a client connection through the sniffer to a server that the test
// writes by hand, on real TCP connections.
type relay struct {
	client *tls.Conn
	br     *bufio.Reader
	ended  chan error // what HandleTLS returned
	over   chan struct{}
	txs    chan HTTPRoundTripInfo
}

const testReadTimeout = 300 * time.Millisecond

func startRelay(t *testing.T, server func(c net.Conn, br *bufio.Reader)) *relay {
	t.Helper()
	return startRelayLimit(t, testReadTimeout, server)
}

// longLimit is for a test in which ReadTimeout must not be what ends the wait.
const longLimit = 15 * time.Second

func startRelayLimit(t *testing.T, readTimeout time.Duration, server func(c net.Conn, br *bufio.Reader)) *relay {
	t.Helper()
	// Every greywatch build sets a hold hook: it selects the deferred path.
	orig := GlobalHTTPRequestHoldHook
	GlobalHTTPRequestHoldHook = func(context.Context, HTTPRequestHoldInfo) error { return nil }
	ca, caKey := generateTestCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf, err := tls_util.GenerateCertificate("example.com", time.Hour, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Cert.Raw}, PrivateKey: leaf.Key}}})
	if err != nil {
		t.Fatal(err)
	}
	serverEnd := make(chan struct{})
	go func() {
		defer close(serverEnd)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		server(c, bufio.NewReader(c))
	}()
	r := &relay{ended: make(chan error, 1), over: make(chan struct{}), txs: make(chan HTTPRoundTripInfo, 8)}
	s := newTestSniffer(ca, caKey)
	s.ReadTimeout = readTimeout
	s.OnHTTPRoundTrip = func(i HTTPRoundTripInfo) { r.txs <- i }
	side, client := startTLSClientTCP(t, "example.com", pool)
	r.client, r.br = client, bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		err := s.HandleTLS(context.Background(), "tcp", side,
			WithDial(func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }),
			WithRecorderObject(&xrecorder.HandlerRecorderObject{Host: "example.com:443"}), WithLog(testLog))
		side.Close() // as the handlers do
		r.ended <- err
		close(r.over)
	}()
	t.Cleanup(func() {
		client.NetConn().Close()
		ln.Close()
		<-serverEnd
		<-r.over
		GlobalHTTPRequestHoldHook = orig
	})
	return r
}

func (r *relay) send(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(r.client, s); err != nil {
		t.Fatal(err)
	}
}

func (r *relay) answer(t *testing.T, status int, body string) *http.Response {
	t.Helper()
	resp, err := http.ReadResponse(r.br, nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status || string(b) != body {
		t.Fatalf("answer %d %q (%v), want %d %q", resp.StatusCode, b, err, status, body)
	}
	return resp
}

func (r *relay) endsWithin(t *testing.T, d time.Duration) error {
	t.Helper()
	select {
	case err := <-r.ended:
		return err
	case <-time.After(d):
		t.Fatalf("the relay still runs after %v", d)
		return nil
	}
}

func (r *relay) recorded(t *testing.T) HTTPRoundTripInfo {
	t.Helper()
	select {
	case i := <-r.txs:
		return i
	case <-time.After(5 * time.Second):
		t.Fatal("not recorded")
		return HTTPRoundTripInfo{}
	}
}

const (
	get = "GET /%s HTTP/1.1\r\nHost: example.com\r\n\r\n"
	ok2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
)

func getReq(path string) string { return strings.Replace(get, "%s", path, 1) }

// readReq reads one whole request on the server's side.
func readReq(t *testing.T, br *bufio.Reader) (path string, body []byte) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", nil
	}
	body, _ = io.ReadAll(req.Body)
	return req.URL.Path, body
}

// A server can take longer than ReadTimeout, also for the second request of
// a connection.
func TestSlowAnswerArrives(t *testing.T) {
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		for range 2 {
			readReq(t, br)
			time.Sleep(3 * testReadTimeout)
			io.WriteString(c, ok2)
		}
	})
	for range 2 {
		r.send(t, getReq("slow"))
		r.answer(t, 200, "ok")
		if i := r.recorded(t); i.StatusCode != 200 || i.DurationMs < testReadTimeout.Milliseconds() {
			t.Fatalf("recorded %d after %d ms", i.StatusCode, i.DurationMs)
		}
	}
}

// The next request can arrive before the answer: it stays whole and is
// answered after it.
func TestEarlyNextRequestIsKept(t *testing.T) {
	paths := make(chan string, 3)
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		for range 3 {
			p, body := readReq(t, br)
			paths <- p + string(body)
			time.Sleep(testReadTimeout / 3)
			io.WriteString(c, ok2)
		}
	})
	r.send(t, getReq("1")+"POST /2 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody"+getReq("3"))
	for _, want := range []string{"/1", "/2body", "/3"} {
		r.answer(t, 200, "ok")
		if got := <-paths; got != want {
			t.Fatalf("the server got %q, want %q", got, want)
		}
	}
}

// A client whose connection breaks ends the wait at once: the server sees the
// close. (A normal close looks like a half-close: TestHalfClosedClient.)
func TestClientGoneClosesUpstream(t *testing.T) {
	asked, closed := make(chan struct{}), make(chan struct{})
	r := startRelayLimit(t, longLimit, func(_ net.Conn, br *bufio.Reader) {
		readReq(t, br)
		close(asked)
		br.ReadByte()
		close(closed)
	})
	r.send(t, getReq("x"))
	<-asked
	_ = r.client.NetConn().(*net.TCPConn).SetLinger(0) // a reset
	r.client.NetConn().Close()
	select {
	case <-closed:
	case <-time.After(longLimit / 3):
		t.Fatal("the upstream connection is still open")
	}
	r.endsWithin(t, 5*time.Second)
}

// A client that only ends its sending side still gets an answer that comes
// within ReadTimeout, and does not hold the connection for longer.
func TestHalfClosedClient(t *testing.T) {
	for _, tc := range []struct {
		name         string
		limit, delay time.Duration
		ok           bool
	}{{"in time", longLimit, testReadTimeout, true}, {"too late", testReadTimeout, longLimit, false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := startRelayLimit(t, tc.limit, func(c net.Conn, br *bufio.Reader) {
				readReq(t, br)
				_ = c.SetReadDeadline(time.Now().Add(tc.delay))
				if _, err := br.ReadByte(); errors.Is(err, io.EOF) {
					return // the proxy gave up
				}
				io.WriteString(c, ok2)
			})
			r.send(t, getReq("x"))
			if err := r.client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if tc.ok {
				r.answer(t, 200, "ok")
				return
			}
			if err := r.endsWithin(t, longLimit/3); err == nil {
				t.Fatal("no error for a request without an answer")
			}
		})
	}
}

// A long body after the half-close is not cut by the limit for its head.
func TestHalfCloseDoesNotCutTheBody(t *testing.T) {
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		readReq(t, br)
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
		time.Sleep(3 * testReadTimeout)
		io.WriteString(c, "k")
	})
	r.send(t, getReq("x"))
	_ = r.client.CloseWrite()
	r.answer(t, 200, "ok")
}

// A server that refuses an upload early is heard, whether the upload fails
// before the proxy looks (the server closes) or still runs (it stops
// reading), and whether or not the client asked for a close.
func TestEarlyRefusalReachesTheClient(t *testing.T) {
	const size = 32 << 20
	for _, tc := range []struct {
		name   string
		closes bool
		header string
	}{
		{"the send failed", true, ""},
		{"the send still runs", false, ""},
		{"the send failed, Connection: close", true, "Connection: close\r\n"},
		{"the send still runs, Connection: close", false, "Connection: close\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.closes { // wait for the failure: no luck of timing
				defer func(d time.Duration) { uploadEndTime = d }(uploadEndTime)
				uploadEndTime = 10 * time.Second
			}
			end := make(chan struct{})
			t.Run("", func(t *testing.T) {
				r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
					if _, err := http.ReadRequest(br); err != nil {
						return
					}
					io.WriteString(c, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\n\r\nbig")
					if !tc.closes {
						<-end
					}
				})
				defer close(end)
				// A client that sends it all before it reads the answer.
				r.send(t, "POST /up HTTP/1.1\r\nHost: example.com\r\n"+tc.header+"Content-Length: 33554432\r\n\r\n")
				if _, err := r.client.Write(make([]byte, size)); err != nil {
					t.Fatalf("the upload was cut off: %v", err)
				}
				if resp := r.answer(t, 413, "big"); !resp.Close {
					t.Error("the client may use the connection again")
				}
				if i := r.recorded(t); i.StatusCode != 413 || len(i.RequestBody) == 0 {
					t.Errorf("recorded %d with %d body bytes", i.StatusCode, len(i.RequestBody))
				}
				r.endsWithin(t, 5*time.Second)
			})
		})
	}
}

// A client that breaks its upload off ends the server's connection at once.
func TestAbortedUploadClosesUpstream(t *testing.T) {
	asked, closed := make(chan struct{}), make(chan struct{})
	r := startRelay(t, func(_ net.Conn, br *bufio.Reader) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		close(asked)
		io.Copy(io.Discard, req.Body)
		close(closed)
	})
	r.send(t, "POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000000\r\n\r\nabc")
	<-asked
	r.client.NetConn().Close()
	select {
	case <-closed:
	case <-time.After(earlyAnswerTime / 2):
		t.Fatal("the upstream connection is still open")
	}
}

// The drain of a denied request ends when its client neither sends the rest
// nor closes.
func TestDrainOfAStalledClientEnds(t *testing.T) {
	r := startRelay(t, func(_ net.Conn, br *bufio.Reader) { br.ReadByte() })
	GlobalHTTPRequestHoldHook = func(context.Context, HTTPRequestHoldInfo) error { return errors.New("denied") }
	r.send(t, "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1000\r\n\r\nabc")
	resp, err := http.ReadResponse(r.br, nil)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("%v %v", resp, err)
	}
	r.endsWithin(t, 5*denyDrainTime)
}

// An early answer that is no refusal does not end the upload, and the
// connection stays in use.
func TestEarlyAnswerKeepsTheUpload(t *testing.T) {
	const size = 4 << 20
	got := make(chan int, 1)
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.WriteString(c, ok2)
		time.Sleep(testReadTimeout)
		b, _ := io.ReadAll(req.Body)
		got <- len(b)
		readReq(t, br)
		io.WriteString(c, ok2)
	})
	r.send(t, "POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4194304\r\n\r\n")
	body := bytes.Repeat([]byte("x"), size)
	if _, err := r.client.Write(body[:1000]); err != nil {
		t.Fatal(err)
	}
	r.answer(t, 200, "ok")
	if _, err := r.client.Write(body[1000:]); err != nil {
		t.Fatal(err)
	}
	if n := <-got; n != size {
		t.Fatalf("the server got %d bytes, want %d", n, size)
	}
	if i := r.recorded(t); len(i.RequestBody) == 0 {
		t.Error("recorded without the request's body")
	}
	r.send(t, getReq("next"))
	r.answer(t, 200, "ok")
}

// A server that answers early and closes takes no more of the body: the
// client's connection ends too, also when the client sends nothing more and
// the answer is no error (a redirect of a client that waits for 100
// Continue).
func TestEarlyAnswerOfAServerThatCloses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		code   int
		upload bool
	}{
		{"redirect, the client waits", "307 Temporary Redirect", 307, false},
		{"redirect, the client sends", "307 Temporary Redirect", 307, true},
		{"success, the client waits", "200 OK", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startRelayLimit(t, longLimit, func(c net.Conn, br *bufio.Reader) {
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 "+tc.status+"\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n")
			})
			r.send(t, "POST /up HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 33554432\r\n\r\n")
			r.answer(t, tc.code, "")
			if tc.upload {
				// The proxy reads it or ends the connection: no block.
				_, _ = r.client.Write(make([]byte, 32<<20))
			}
			r.endsWithin(t, 5*denyDrainTime)
			if i := r.recorded(t); i.StatusCode != tc.code {
				t.Errorf("recorded %d", i.StatusCode)
			}
		})
	}
}

// A server that answers early with Connection: close can still wait for the
// body. A client that sends none of it does not hold the relay for longer
// than ReadTimeout.
func TestEarlyClosingAnswerAndASilentClient(t *testing.T) {
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: /x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		io.Copy(io.Discard, req.Body) // to the EOF
	})
	r.send(t, "POST /up HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 1000\r\n\r\n")
	r.answer(t, 307, "")
	r.endsWithin(t, testReadTimeout+5*denyDrainTime)
	if i := r.recorded(t); i.StatusCode != 307 {
		t.Errorf("recorded %d", i.StatusCode)
	}
}

// The same answer does not cut an upload that goes on, however long it takes.
func TestEarlyClosingAnswerKeepsARunningUpload(t *testing.T) {
	const parts, size = 12, 1000
	got := make(chan int, 1)
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
		b, _ := io.ReadAll(req.Body)
		got <- len(b)
	})
	r.send(t, "POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12000\r\n\r\n")
	r.answer(t, 200, "ok")
	for range parts { // longer than ReadTimeout in all
		time.Sleep(testReadTimeout / 6)
		if _, err := r.client.Write(make([]byte, size)); err != nil {
			t.Fatalf("the upload was cut off: %v", err)
		}
	}
	select {
	case n := <-got:
		if n != parts*size {
			t.Fatalf("the server got %d bytes, want %d", n, parts*size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not get the whole body")
	}
	if i := r.recorded(t); len(i.RequestBody) != parts*size {
		t.Errorf("recorded %d body bytes", len(i.RequestBody))
	}
}

// 100 Continue reaches a client that waits for it before it sends the body.
func TestContinueIsPassedOn(t *testing.T) {
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
		io.Copy(io.Discard, req.Body)
		io.WriteString(c, ok2)
	})
	r.send(t, "POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n")
	r.answer(t, 100, "")
	r.send(t, "body")
	r.answer(t, 200, "ok")
}

// Interim answers go before the final one, for each request of a connection.
func TestInterimAnswersArePassedOn(t *testing.T) {
	const hints = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		for range 2 {
			readReq(t, br)
			io.WriteString(c, "HTTP/1.1 102 Processing\r\n\r\n"+hints+ok2)
		}
	})
	for range 2 {
		r.send(t, getReq("x"))
		r.answer(t, 102, "")
		if resp := r.answer(t, 103, ""); resp.Header.Get("Link") != "</a.css>" || resp.Header.Get("Content-Length") != "" {
			t.Fatalf("headers of the hints: %v", resp.Header)
		}
		r.answer(t, 200, "ok")
		if i := r.recorded(t); i.StatusCode != 200 {
			t.Fatalf("recorded %d", i.StatusCode)
		}
	}
}

// A server that closes without an answer ends the request at once.
func TestServerClosesWithoutAnswer(t *testing.T) {
	r := startRelay(t, func(_ net.Conn, br *bufio.Reader) { readReq(t, br) })
	r.send(t, getReq("x"))
	if err := r.endsWithin(t, 2*time.Second); err == nil {
		t.Fatal("no error")
	}
}

// After a slow 101 both directions flow, from the first byte.
func TestUpgradeAfterTheWatch(t *testing.T) {
	r := startRelay(t, func(c net.Conn, br *bufio.Reader) {
		readReq(t, br)
		time.Sleep(2 * testReadTimeout)
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		io.Copy(c, br)
	})
	r.send(t, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	resp, err := http.ReadResponse(r.br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("%v %v", resp, err)
	}
	for _, m := range []string{"first", "second"} {
		r.send(t, m)
		b := make([]byte, len(m))
		if _, err := io.ReadFull(r.br, b); err != nil || string(b) != m {
			t.Fatalf("echo %q (%v), want %q", b, err, m)
		}
	}
}
