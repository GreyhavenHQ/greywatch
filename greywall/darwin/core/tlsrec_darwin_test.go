package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

func drainChunks(t *testing.T) []endpointwire.TLSChunkFrame {
	t.Helper()
	var out []endpointwire.TLSChunkFrame
	for _, l := range bytes.Split(bytes.TrimSpace(drainTLSChunks()), []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var f endpointwire.TLSChunkFrame
		if err := json.Unmarshal(l, &f); err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

// A pinned-style flow (not intercepted: MITM off)
// whose host the local layer wants bodies for is recorded byte for byte;
// the recording plus the client's key log decrypts to the HTTP exchange.
func TestRecordPassthroughDecrypts(t *testing.T) {
	const sni = "api.anthropic.com"
	upCA, upKey, _, _ := genCA(t)
	upHost, upPort := upstreamTLS(t, genLeaf(t, upCA, upKey, sni))
	roots := x509.NewCertPool()
	roots.AddCert(upCA)

	withLocalEngine(t)                             // no CA: MITM off, the flow passes through
	f, _ := profile.Parse([]byte(`{"version":1}`)) // default profile: AI hosts get bodies
	l, _ := profile.Compile(f, profile.Options{Home: "/Users/dev"})
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
	keylogOn.Store(true)
	t.Cleanup(func() { keylogOn.Store(false) })
	drainTLSChunks()

	signing := "com.anthropic.claudefordesktop"
	fs := newTestFlow(nil)
	fs.uid, fs.pid, fs.pidVersion = localUID, 4343, 2
	fs.dstIP, fs.dstPort = upHost, upPort
	fs.setProfile(appProfile{SigningID: &signing}, "")

	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientLn.Close() })
	svcCh := make(chan net.Conn, 1)
	go func() {
		if c, err := clientLn.Accept(); err == nil {
			svcCh <- c
		}
	}()
	raw, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	svc := <-svcCh
	defer svc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := svc.Read(buf)
			if n > 0 {
				select {
				case fs.outbound <- append([]byte(nil), buf[:n]...):
				case <-fs.done:
					return
				}
			}
			if err != nil {
				fs.clientDoneOnce.Do(func() { close(fs.clientDone) })
				return
			}
		}
	}()
	withHostHooks(t, func(id uint64, data []byte) {
		if data == nil {
			if cw, ok := svc.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return
		}
		_, _ = svc.Write(data)
		go func() {
			select {
			case fs.writeDone <- struct{}{}:
			case <-fs.done:
			}
		}()
	}, func(uint64) { _ = svc.Close() })
	relayDone := make(chan struct{})
	go func() { fs.connectAndRelay(nil); close(relayDone) }()

	var keys bytes.Buffer
	tconn := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: roots, KeyLogWriter: &keys, NextProtos: []string{"http/1.1"}})
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("handshake (the real server's cert, no MITM): %v", err)
	}
	body := `{"model":"claude","messages":[{"role":"user","content":"hello"}]}`
	if _, err := io.WriteString(tconn, "POST /v1/messages HTTP/1.1\r\nHost: "+sni+"\r\nContent-Type: application/json\r\nContent-Length: "+
		strconv.Itoa(len(body))+"\r\n\r\n"+body); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(got) != "hi" {
		t.Fatalf("relayed response %q", got)
	}
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not end")
	}

	chunks := drainChunks(t)
	if len(chunks) < 3 || !chunks[len(chunks)-1].End || chunks[len(chunks)-1].Lost {
		t.Fatalf("chunks: %d, last %+v", len(chunks), chunks[len(chunks)-1])
	}
	if c := chunks[0]; c.Host != sni || c.Local == nil || c.Local.Profile != profile.DefaultID {
		t.Fatalf("chunk meta %+v", c)
	}
	ix := keylog.NewIndex(time.Hour)
	ix.Add(&keys)
	conn := keylog.NewConn(ix.Get, keylog.DefaultLimits)
	var txns []keylog.Txn
	for _, c := range chunks {
		if c.End {
			break
		}
		got, err := conn.Feed(keylog.Dir(c.Dir), c.Data)
		if err != nil && !errors.Is(err, keylog.ErrNoKeys) {
			t.Fatalf("decrypt: %v", err)
		}
		txns = append(txns, got...)
	}
	txns = append(txns, conn.Close()...)
	if len(txns) != 1 || txns[0].Method != "POST" || txns[0].URI != "/v1/messages" ||
		!strings.Contains(string(txns[0].RequestBody), `"content":"hello"`) || string(txns[0].ResponseBody) != "hi" {
		t.Fatalf("decrypted %+v", txns)
	}
}

// Off by default, and only hosts the local layer wants bodies for.
func TestRecordingGates(t *testing.T) {
	f, _ := profile.Parse([]byte(`{"version":1}`))
	l, _ := profile.Compile(f, profile.Options{Home: "/Users/dev"})
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
	withLocalEngine(t)
	fs := localTestFlow("com.example.editor")
	ai := fs.resolveLocal("api.anthropic.com")
	if r := fs.startRecording("api.anthropic.com", "tls", ai); r != nil {
		t.Fatal("recorded with the key log off")
	}
	keylogOn.Store(true)
	t.Cleanup(func() { keylogOn.Store(false) })
	if r := fs.startRecording("github.com", "tls", fs.resolveLocal("github.com")); r != nil {
		t.Fatal("recorded a host without bodies")
	}
	if r := fs.startRecording("api.anthropic.com", "http", ai); r != nil {
		t.Fatal("recorded plain HTTP")
	}
	r := fs.startRecording("api.anthropic.com", "tls", ai)
	if r == nil {
		t.Fatal("not recorded")
	}
	// Past the per-flow bound the recording is lost, with an audit event.
	auditBuf.Drain()
	r.add(0, make([]byte, 10))
	r.add(0, make([]byte, recFlowMax))
	r.end()
	chunks := drainChunks(t)
	last := chunks[len(chunks)-1]
	if !last.End || !last.Lost {
		t.Fatalf("last chunk %+v", last)
	}
	ev := drainAuditEvents(t)
	if len(ev) != 1 || ev[0].Reason != "keylog_dropped" {
		t.Fatalf("audit %+v", ev)
	}
	releaseSession(sessionID(fs.pid, fs.pidVersion))
}

// Off stops live recordings and drops what was not drained; end frames
// count toward the buffer bound, so an undrained buffer stays bounded.
func TestKeylogOffStopsRecording(t *testing.T) {
	f, _ := profile.Parse([]byte(`{"version":1}`))
	l, _ := profile.Compile(f, profile.Options{Home: "/Users/dev"})
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
	withLocalEngine(t)
	fs := localTestFlow("com.example.editor")
	ai := fs.resolveLocal("api.anthropic.com")
	setKeylog(true)
	t.Cleanup(func() { setKeylog(false) })
	r := fs.startRecording("api.anthropic.com", "tls", ai)
	if r == nil {
		t.Fatal("not recorded")
	}
	r.add(0, make([]byte, recChunk)) // one full chunk, buffered
	setKeylog(false)
	r.add(1, make([]byte, 10))
	r.end()
	if b := drainTLSChunks(); b != nil {
		t.Fatalf("frames after off: %s", b)
	}

	setKeylog(true)
	recMu.Lock()
	recBufSize = recBufMax - recEndCost/2 // full: nobody drains
	recMu.Unlock()
	r = fs.startRecording("api.anthropic.com", "tls", ai)
	r.end()
	recMu.Lock()
	n, size := len(recBuf), recBufSize
	recMu.Unlock()
	if n != 0 || size > recBufMax {
		t.Fatalf("end frame added to a full buffer: %d frames, %d bytes", n, size)
	}
	setKeylog(false)
	releaseSession(sessionID(fs.pid, fs.pidVersion))
}
