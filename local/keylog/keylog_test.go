package keylog

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recConn records the raw bytes of each direction, as the NE tees them.
type recConn struct {
	net.Conn
	mu       sync.Mutex
	c2s, s2c bytes.Buffer
}

func (r *recConn) Write(p []byte) (int, error) {
	n, err := r.Conn.Write(p)
	r.mu.Lock()
	r.c2s.Write(p[:n])
	r.mu.Unlock()
	return n, err
}

func (r *recConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.mu.Lock()
	r.s2c.Write(p[:n])
	r.mu.Unlock()
	return n, err
}

func handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/v1/messages":
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"echo":%q}`, body)
	case "/stream":
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < 3; i++ {
			_, _ = fmt.Fprintf(w, "data: chunk %d\n\n", i)
			w.(http.Flusher).Flush()
		}
	case "/gz":
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(strings.Repeat("compressed ", 100)))
		_ = zw.Close()
	}
}

// record runs requests over one recorded TLS 1.3 connection and returns the
// two directions and the key log.
// setup, if given, changes the server's and the client's TLS config.
func record(t *testing.T, h2 bool, maxVersion uint16, setup ...func(srv, cli *tls.Config)) (c2s, s2c, keys []byte) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(handler))
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{MaxVersion: maxVersion}
	srv.StartTLS()
	defer srv.Close()

	var keylog bytes.Buffer
	var rc *recConn
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.KeyLogWriter = &keylog
	tr.ForceAttemptHTTP2 = h2
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	tr.MaxConnsPerHost = 1
	for _, f := range setup {
		f(srv.TLS, tr.TLSClientConfig)
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		rc = &recConn{Conn: c}
		return rc, nil
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	do := func(method, path, body string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	do("POST", "/v1/messages", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	do("GET", "/stream", "")
	do("GET", "/gz", "")
	tr.CloseIdleConnections()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]byte(nil), rc.c2s.Bytes()...), append([]byte(nil), rc.s2c.Bytes()...), keylog.Bytes()
}

// feed sends both directions in small pieces: the server side first, so the
// client's records wait for nothing and the server's wait for the random.
func feed(t *testing.T, c *Conn, c2s, s2c []byte, chunk int) []Txn {
	t.Helper()
	var out []Txn
	for _, part := range []struct {
		d Dir
		b []byte
	}{{ServerToClient, s2c}, {ClientToServer, c2s}} {
		for i := 0; i < len(part.b); i += chunk {
			txns, err := c.Feed(part.d, part.b[i:min(i+chunk, len(part.b))])
			if err != nil && !errors.Is(err, ErrNoKeys) {
				t.Fatalf("feed: %v", err)
			}
			out = append(out, txns...)
		}
	}
	return append(out, c.Close()...)
}

func checkTxns(t *testing.T, txns []Txn, proto string) {
	t.Helper()
	if len(txns) != 3 {
		t.Fatalf("%d transactions: %+v", len(txns), txns)
	}
	byPath := map[string]Txn{}
	for _, x := range txns {
		byPath[x.URI] = x
		if x.Proto != proto || !x.Complete || x.Status != 200 || !strings.HasPrefix(x.Host, "127.0.0.1:") {
			t.Fatalf("txn %+v", x)
		}
	}
	m := byPath["/v1/messages"]
	if m.Method != "POST" || !strings.Contains(string(m.RequestBody), `"content":"hi"`) ||
		!strings.Contains(string(m.ResponseBody), `"echo"`) || m.RequestHeaders.Get("Content-Type") != "application/json" {
		t.Fatalf("messages: %q -> %q", m.RequestBody, m.ResponseBody)
	}
	if s := byPath["/stream"]; string(s.ResponseBody) != "data: chunk 0\n\ndata: chunk 1\n\ndata: chunk 2\n\n" {
		t.Fatalf("stream body %q", s.ResponseBody)
	}
	gz := byPath["/gz"]
	if gz.ResponseHeaders.Get("Content-Encoding") != "gzip" {
		t.Fatalf("gz headers %v", gz.ResponseHeaders)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz.ResponseBody))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if string(plain) != strings.Repeat("compressed ", 100) {
		t.Fatal("gz body not raw on the wire")
	}
}

func TestDecryptHTTP2(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)
	ix := NewIndex(time.Hour)
	if ix.Add(bytes.NewReader(keys)) < 4 {
		t.Fatalf("key log: %s", keys)
	}
	checkTxns(t, feed(t, NewConn(ix.Get, DefaultLimits), c2s, s2c, 700), "HTTP/2.0")
}

func TestDecryptHTTP1(t *testing.T) {
	c2s, s2c, keys := record(t, false, 0)
	ix := NewIndex(time.Hour)
	ix.Add(bytes.NewReader(keys))
	checkTxns(t, feed(t, NewConn(ix.Get, DefaultLimits), c2s, s2c, 333), "HTTP/1.1")
}

// Keys that arrive after the bytes: ErrNoKeys, then Retry decrypts.
func TestKeysLate(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)
	ix := NewIndex(time.Hour)
	c := NewConn(ix.Get, DefaultLimits)
	if _, err := c.Feed(ClientToServer, c2s); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("client without keys: %v", err)
	}
	if _, err := c.Feed(ServerToClient, s2c); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("server without keys: %v", err)
	}
	if _, ok := c.ClientRandom(); !ok {
		t.Fatal("no client random")
	}
	ix.Add(bytes.NewReader(keys))
	txns, err := c.Retry()
	if err != nil {
		t.Fatal(err)
	}
	checkTxns(t, append(txns, c.Close()...), "HTTP/2.0")
}

// Wrong keys fail; TLS 1.2 is reported unsupported.
func TestBadKeysAndTLS12(t *testing.T) {
	c2s, s2c, keys := record(t, true, 0)
	bad := bytes.ReplaceAll(keys, []byte("SECRET_0 "), []byte("SECRET_0 "))
	lines := strings.Split(string(bad), "\n")
	for i, l := range lines { // flip one hex digit of every secret
		if f := strings.Fields(l); len(f) == 3 {
			s := []byte(f[2])
			s[0] ^= 1
			lines[i] = f[0] + " " + f[1] + " " + string(s)
		}
	}
	ix := NewIndex(time.Hour)
	ix.Add(strings.NewReader(strings.Join(lines, "\n")))
	c := NewConn(ix.Get, DefaultLimits)
	_, err1 := c.Feed(ServerToClient, s2c)
	_, err2 := c.Feed(ClientToServer, c2s)
	if err1 == nil && err2 == nil {
		t.Fatal("wrong keys decrypted")
	}

	c2s, s2c, keys = record(t, true, tls.VersionTLS12)
	ix = NewIndex(time.Hour)
	ix.Add(bytes.NewReader(keys))
	c = NewConn(ix.Get, DefaultLimits)
	_, _ = c.Feed(ClientToServer, c2s)
	if _, err := c.Feed(ServerToClient, s2c); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("TLS 1.2: %v", err)
	}
}

func TestIndexTTL(t *testing.T) {
	ix := NewIndex(time.Minute)
	now := time.Unix(1000, 0)
	ix.now = func() time.Time { return now }
	rnd := strings.Repeat("ab", 32)
	ix.Add(strings.NewReader("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + rnd + " 01\nbad line\nSERVER_HANDSHAKE_TRAFFIC_SECRET " + rnd + " 02\n"))
	if ix.Len() != 1 {
		t.Fatal("not added")
	}
	var r [32]byte
	for i := range r {
		r[i] = 0xab
	}
	if _, ok := ix.Get(r); ok {
		t.Fatal("incomplete secrets returned")
	}
	now = now.Add(2 * time.Minute)
	ix.Add(strings.NewReader(""))
	if ix.Len() != 0 {
		t.Fatal("not expired")
	}
}

// Body caps: head, tail and the truncated flag.
func TestBodyCaps(t *testing.T) {
	b := body{headMax: 4, tailMax: 3}
	b.write([]byte("abcdefgh"))
	b.write([]byte("ij"))
	if string(b.head) != "abcd" || string(b.tailBytes()) != "hij" || !b.cut {
		t.Fatalf("%q %q %v", b.head, b.tailBytes(), b.cut)
	}
}
