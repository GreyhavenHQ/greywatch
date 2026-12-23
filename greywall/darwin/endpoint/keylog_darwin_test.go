package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

type tapConn struct {
	net.Conn
	mu       sync.Mutex
	c2s, s2c bytes.Buffer
}

func (c *tapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.c2s.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *tapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.s2c.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

// recordOneExchange runs one HTTP/1.1 POST over TLS 1.3 and returns the raw
// bytes of each direction and the client's key log.
func recordOneExchange(t *testing.T) (c2s, s2c, keys []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "claude.ai"}, DNSNames: []string{"claude.ai"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cli, srv := net.Pipe()
	go func() {
		s := tls.Server(srv, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		defer s.Close()
		if _, err := http.ReadRequest(bufio.NewReader(s)); err != nil {
			return
		}
		_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
	}()
	tap := &tapConn{Conn: cli}
	var kl bytes.Buffer
	c := tls.Client(tap, &tls.Config{ServerName: "claude.ai", InsecureSkipVerify: true, KeyLogWriter: &kl}) //nolint:gosec // test peer
	body := `{"prompt":"hello"}`
	if _, err := io.WriteString(c, "POST /api/append_message HTTP/1.1\r\nHost: claude.ai\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n"+body); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = c.Close()
	tap.mu.Lock()
	defer tap.mu.Unlock()
	return tap.c2s.Bytes(), tap.s2c.Bytes(), kl.Bytes()
}

// Switch on, chunks in, a local-only HTTP row out; switch off
// deletes the key file.
func TestKeylogHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // the key file lives under ~/.greywatch
	dir := startTestLocal(t)
	localMu.Lock()
	st := localStore
	localMu.Unlock()
	if _, on := applyKeylog(); on {
		t.Fatal("on by default")
	}
	set := st.Settings()
	set.KeylogCapture = true
	if err := st.SetSettings(set); err != nil {
		t.Fatal(err)
	}
	path, on := applyKeylog()
	if !on {
		t.Fatal("switch on ignored")
	}
	t.Cleanup(func() { set.KeylogCapture = false; _ = st.SetSettings(set); applyKeylog() })
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", fi, err)
	}
	if strings.ContainsAny(path, " \t") || !strings.HasSuffix(path, "/.greywatch/keylog.txt") {
		t.Fatalf("key file path %q", path)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("key dir %v %v", fi, err)
	}

	c2s, s2c, keys := recordOneExchange(t)
	if err := os.WriteFile(path, keys, 0o600); err != nil { // the app writes it
		t.Fatal(err)
	}
	tag := &endpointwire.LocalTag{Profile: "default", Exe: "com.anthropic.claudefordesktop"}
	// The same exchange tagged with another user's uid, sent
	// first, is not decrypted or stored here (the one row below is k1's).
	other := &endpointwire.LocalTag{Profile: "default", Exe: "com.anthropic.claudefordesktop", UID: selfUID + 1}
	var nd bytes.Buffer
	for _, f := range []endpointwire.TLSChunkFrame{
		{ConnID: "k2", Dir: 0, Seq: 0, Data: c2s, Host: "claude.ai", SessionID: "b:2:1", DestPort: 443, Local: other},
		{ConnID: "k2", Dir: 1, Seq: 0, Data: s2c, Host: "claude.ai", SessionID: "b:2:1", DestPort: 443, Local: other},
		{ConnID: "k2", End: true, Chunks: [2]int{1, 1}, Local: other},
		{ConnID: "k1", Dir: 0, Seq: 0, Data: c2s, Host: "claude.ai", SessionID: "b:1:1", DestPort: 443, Local: tag},
		{ConnID: "k1", Dir: 1, Seq: 0, Data: s2c, Host: "claude.ai", SessionID: "b:1:1", DestPort: 443, Local: tag},
		{ConnID: "k1", End: true, Chunks: [2]int{1, 1}, Local: tag},
	} {
		b, _ := json.Marshal(f)
		nd.Write(append(b, '\n'))
	}
	ingestTLSChunks(nd.Bytes())
	// Off deletes the key file.
	set.KeylogCapture = false
	_ = st.SetSettings(set)
	if _, on := applyKeylog(); on {
		t.Fatal("still on")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("key file kept: %v", err)
	}

	rs := readLocal(t, dir)
	rows, _, err := rs.HTTP(store.Query{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %d %v", len(rows), err)
	}
	r := rows[0]
	if r.Method != "POST" || r.URI != "/api/append_message" || r.Status != 200 || r.Exe != "com.anthropic.claudefordesktop" || r.Session != "b:1:1" {
		t.Fatalf("row %+v", r)
	}
	c, err := rs.HTTPContent(store.Ref{Day: r.Day, ID: r.ID})
	if err != nil || !strings.Contains(string(c.RequestBody), "hello") || string(c.ResponseBody) != `{"ok":true}` {
		t.Fatalf("content %v %+v", err, c)
	}
}
