package netcap

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/attribution"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/mitm"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/keylog"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// waitQuiet gives a flow time to report (for checks that nothing came).
func waitQuiet() { time.Sleep(700 * time.Millisecond) }

// uidResolver attributes every flow to this process, with its uid.
type uidResolver struct{}

func (uidResolver) Lookup(_, _ netip.AddrPort) (attribution.Result, bool) {
	return attribution.Result{PID: os.Getpid(), UID: uint32(os.Getuid())}, true
}
func (uidResolver) Name() string { return "uid" }

func localCapture(t *testing.T, sink Sink, layerJSON string) *Capture {
	t.Helper()
	c, err := New(Options{ProxyPort: 1}, uidResolver{}, selfProcs{}, nil, sink)
	if err != nil {
		t.Fatal(err)
	}
	if layerJSON == "" {
		return c
	}
	l := compileLayer(t, layerJSON)
	me := uint32(os.Getuid())
	c.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == me {
			return l
		}
		return nil
	})
	return c
}

// The default profile captures every flow of its user locally: a net event
// tagged with the owner uid. Without a layer source the same flow produces
// nothing.
func TestLocalLayerNetEvent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer upstream.Close()
	for _, withLayer := range []bool{false, true} {
		sink := &recSink{}
		layer := ""
		if withLayer {
			layer = "default"
		}
		c := localCapture(t, sink, layer)
		conn := intercept(t, c)(upstream.Listener.Addr().String())
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
		_, _ = io.ReadAll(conn)
		conn.Close()
		if !withLayer {
			waitQuiet()
			sink.mu.Lock()
			n := len(sink.net)
			sink.mu.Unlock()
			if n != 0 {
				t.Fatalf("no layer: %d net events", n)
			}
			continue
		}
		waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
		sink.mu.Lock()
		ev := sink.net[0]
		sink.mu.Unlock()
		if ev.Local == nil || ev.Local.Profile != "default" || ev.Local.UID != uint32(os.Getuid()) {
			t.Fatalf("net event %+v local %+v", ev, ev.Local)
		}
	}
}

// A profile that wants a host's bodies makes netcap intercept it: the
// transaction is captured for the user (local tag).
func TestLocalLayerMITMCapturesBodies(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	sink := &recSink{}
	c := localCapture(t, sink, fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["example.com"]}]}`, selfPath))
	certPEM, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	}))
	defer upstream.Close()
	c.SetMITMCA(certPEM, keyPEM)
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	if err := c.eng.EnableMITM(certPEM, keyPEM, pool); err != nil {
		t.Fatal(err)
	}
	c.mitmAllowed.Store(true)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	raw := intercept(t, c)(upstream.Listener.Addr().String())
	tconn := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("handshake through the local MITM: %v", err)
	}
	fmt.Fprintf(tconn, "POST /v1/x HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	body, _ := io.ReadAll(tconn)
	tconn.Close()
	if !contains(string(body), `"/v1/x"`) {
		t.Fatalf("response %q", body)
	}
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.http) >= 1 && len(sink.net) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	tx := sink.http[0]
	if tx.Local == nil || tx.Local.Profile != "self" || tx.Local.UID != uint32(os.Getuid()) || tx.Payload.URI != "/v1/x" {
		t.Fatalf("txn %+v local %+v", tx, tx.Local)
	}
	if ev := sink.net[0]; ev.Local == nil {
		t.Fatalf("net event local %+v", ev.Local)
	}
}

// A client that rejects the MITM leaf teaches the learned bypass:
// the failure is audited, the entry announced once, and the next flow of
// the same program to the host is relayed untouched (the client then sees
// the server's own certificate), with a bypass_learned audit.
func TestLocalLayerLearnedBypass(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	sink := &recSink{}
	c := localCapture(t, sink, fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["example.com"]}]}`, selfPath))
	certPEM, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }))
	defer upstream.Close()
	c.SetMITMCA(certPEM, keyPEM)
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	if err := c.eng.EnableMITM(certPEM, keyPEM, pool); err != nil {
		t.Fatal(err)
	}
	c.mitmAllowed.Store(true)

	me := uint32(os.Getuid())
	var (
		mu      sync.Mutex
		learned []bypass.Entry
		audits  []audit.Event
		set     bypass.Learned
	)
	c.SetLocalBypass(LocalBypass{
		For: func(uid uint32) *bypass.Learned {
			if uid == me {
				return &set
			}
			return nil
		},
		OnLearned: func(uid uint32, e bypass.Entry) {
			mu.Lock()
			defer mu.Unlock()
			if uid == me {
				learned = append(learned, e)
			}
		},
	})
	c.SetLocalAudit(func(uid uint32, e audit.Event) {
		mu.Lock()
		defer mu.Unlock()
		if uid == me {
			audits = append(audits, e)
		}
	})
	dial := intercept(t, c)

	// 1. The client trusts only the real server: it rejects our leaf.
	raw := dial(upstream.Listener.Addr().String())
	tconn := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tconn.Handshake(); err == nil {
		t.Fatal("the client accepted the MITM leaf")
	}
	tconn.Close()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(learned) == 1 })
	mu.Lock()
	if e := learned[0]; e.Exe != selfPath || e.Host != "example.com" || (e.Reason != audit.ClientAlert && e.Reason != audit.CAUntrusted) {
		t.Fatalf("learned %+v", e)
	}
	mu.Unlock()

	// 2. The same program again: relayed, so the real certificate verifies.
	raw = dial(upstream.Listener.Addr().String())
	tconn = tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("after learning, still intercepted: %v", err)
	}
	fmt.Fprintf(tconn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(tconn)
	tconn.Close()
	if !contains(string(body), "direct") {
		t.Fatalf("response %q", body)
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range audits {
			if e.Reason == audit.BypassLearned && e.Code == 0 {
				return true
			}
		}
		return false
	})
	mu.Lock()
	var failure, newEntry bool
	for _, e := range audits {
		switch {
		case (e.Reason == audit.ClientAlert || e.Reason == audit.CAUntrusted) && e.Host == "example.com" && e.Profile == "self":
			failure = true
		case e.Reason == audit.BypassLearned && e.Code == 1:
			newEntry = true
		}
	}
	if !failure || !newEntry || len(learned) != 1 {
		t.Fatalf("audits %+v learned %d", audits, len(learned))
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.http) != 0 {
		t.Fatalf("a bypassed flow produced %d transactions", len(sink.http))
	}
	mu.Unlock()

	// 3. A process with the certificate variables is tried again. This one still rejects the leaf: learned for every
	// process.
	var asked atomic.Int64
	lb := *c.localBypass.Load()
	lb.HasVars = func(pid int) bool { asked.Add(1); return pid == os.Getpid() }
	c.SetLocalBypass(lb)
	handshake := func() error {
		conn := tls.Client(dial(upstream.Listener.Addr().String()), &tls.Config{ServerName: "example.com", RootCAs: pool, MinVersion: tls.VersionTLS12})
		defer conn.Close()
		return conn.Handshake()
	}
	if handshake() == nil {
		t.Fatal("not tried again with the variables")
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(learned) == 2 && learned[1].Vars })
	n := asked.Load()
	if err := handshake(); err != nil {
		t.Fatalf("learned with the variables, still intercepted: %v", err)
	}
	if asked.Load() != n {
		t.Fatal("asked for the variables although they do not matter any more")
	}
}

// A flow the owner wants bodies of but that is relayed (MITM off
// here) is recorded when the owner's key log is on; the collector decrypts
// it with the client's key log into a local-only transaction. With the key
// log off nothing is recorded.
func TestLocalKeylogRecordsRelayedFlow(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "reply to %s", r.URL.Path)
	}))
	defer upstream.Close()
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	layer := fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["example.com"]}]}`, selfPath)
	me := uint32(os.Getuid())

	for _, on := range []bool{false, true} {
		c := localCapture(t, &recSink{}, layer) // no CA: relayed, not intercepted
		keyFile := filepath.Join(t.TempDir(), "keylog.txt")
		kf, err := os.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		var (
			mu     sync.Mutex
			frames []endpointwire.TLSChunkFrame
			txns   []endpointwire.HTTPTxnFrame
		)
		col := keylog.NewCollector(keyFile, func(f endpointwire.HTTPTxnFrame) {
			mu.Lock()
			txns = append(txns, f)
			mu.Unlock()
		}, nil)
		c.SetLocalKeylog(LocalKeylog{
			On: func(uid uint32) bool { return on && uid == me },
			Sink: func(uid uint32, f endpointwire.TLSChunkFrame) bool {
				mu.Lock()
				frames = append(frames, f)
				mu.Unlock()
				col.Ingest(f)
				return true
			},
		})
		raw := intercept(t, c)(upstream.Listener.Addr().String())
		tconn := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: pool, MinVersion: tls.VersionTLS13, KeyLogWriter: kf})
		if err := tconn.Handshake(); err != nil {
			t.Fatalf("handshake (relayed, real certificate): %v", err)
		}
		fmt.Fprintf(tconn, "GET /v1/keylog HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
		body, _ := io.ReadAll(tconn)
		tconn.Close()
		kf.Close()
		if !contains(string(body), "reply to /v1/keylog") {
			t.Fatalf("response %q", body)
		}
		if !on {
			waitQuiet()
			mu.Lock()
			n := len(frames)
			mu.Unlock()
			if n != 0 {
				t.Fatalf("key log off: %d frames recorded", n)
			}
			continue
		}
		waitFor(t, func() bool {
			col.ReadKeys()
			mu.Lock()
			defer mu.Unlock()
			return len(txns) >= 1 && len(frames) > 0 && frames[len(frames)-1].End
		})
		mu.Lock()
		first, last := frames[0], frames[len(frames)-1]
		tx := txns[0]
		mu.Unlock()
		if first.Dir != 0 || first.Seq != 0 || len(first.Data) == 0 || first.Data[0] != 0x16 || first.Local == nil || first.Local.UID != me {
			t.Fatalf("first frame: dir %d seq %d data %x local %+v", first.Dir, first.Seq, first.Data[:min(len(first.Data), 4)], first.Local)
		}
		if !last.End || last.Lost || last.Chunks[0] == 0 || last.Chunks[1] == 0 {
			t.Fatalf("end frame %+v", last)
		}
		if tx.Payload.URI != "/v1/keylog" || tx.Payload.StatusCode != 200 || tx.Local == nil || tx.Local.UID != me || !contains(string(tx.Payload.ResponseBody), "reply to /v1/keylog") {
			t.Fatalf("decrypted txn %+v local %+v", tx.Payload, tx.Local)
		}
	}
}

// A client that checks the certificate only after the handshake (curl with
// OpenSSL) completes it and then closes without a request: two such closes
// learn the bypass, as an alert would at once.
func TestLocalLayerLearnsSilentClose(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	c := localCapture(t, &recSink{}, fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["example.com"]}]}`, selfPath))
	certPEM, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "direct") }))
	defer upstream.Close()
	c.SetMITMCA(certPEM, keyPEM)
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	if err := c.eng.EnableMITM(certPEM, keyPEM, pool); err != nil {
		t.Fatal(err)
	}
	c.mitmAllowed.Store(true)
	var (
		mu      sync.Mutex
		learned []bypass.Entry
		set     bypass.Learned
	)
	me := uint32(os.Getuid())
	c.SetLocalBypass(LocalBypass{
		For: func(uid uint32) *bypass.Learned { return &set },
		OnLearned: func(uid uint32, e bypass.Entry) {
			mu.Lock()
			defer mu.Unlock()
			if uid == me {
				learned = append(learned, e)
			}
		},
	})
	ours := x509.NewCertPool()
	ours.AppendCertsFromPEM(certPEM)
	dial := intercept(t, c)
	for i := 0; i < 2; i++ {
		raw := dial(upstream.Listener.Addr().String())
		tconn := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: ours, MinVersion: tls.VersionTLS12})
		if err := tconn.Handshake(); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		tconn.Close() // no request
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(learned) == 1 })
	mu.Lock()
	defer mu.Unlock()
	if e := learned[0]; e.Host != "example.com" || e.Exe != selfPath {
		t.Fatalf("learned %+v", e)
	}
}

// uidProcs is selfProcs whose platform names the owner itself,
// as core.UIDs.
type uidProcs struct {
	selfProcs
	uid uint32
	ok  bool
}

func (p uidProcs) UID(int, uint64) (uint32, bool) { return p.uid, p.ok }

// A platform that implements UIDs decides the flow's owner
// number, not the attribution's Result.UID; an owner
// it does not know gets no local layer.
func TestProcessUIDsOverride(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	defer upstream.Close()
	l, err := profile.Compile(nil, profile.Options{Home: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		procs  uidProcs
		tagged bool
	}{
		{uidProcs{uid: 4242, ok: true}, true},
		{uidProcs{ok: false}, false},
	} {
		sink := &recSink{}
		c, err := New(Options{ProxyPort: 1}, uidResolver{}, tc.procs, nil, sink)
		if err != nil {
			t.Fatal(err)
		}
		c.SetLocalLayers(func(uid uint32) *profile.Layer {
			if uid == 4242 {
				return l
			}
			return nil
		})
		conn := intercept(t, c)(upstream.Listener.Addr().String())
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
		_, _ = io.ReadAll(conn)
		conn.Close()
		if !tc.tagged {
			waitQuiet()
			sink.mu.Lock()
			n := len(sink.net)
			sink.mu.Unlock()
			if n != 0 {
				t.Fatalf("unknown owner: %d net events", n)
			}
			continue
		}
		waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
		sink.mu.Lock()
		ev := sink.net[0]
		sink.mu.Unlock()
		if ev.Local == nil || ev.Local.UID != 4242 {
			t.Fatalf("owner from the platform: local %+v", ev.Local)
		}
	}
}

// A connection that stays open: the heartbeat gives an "open" frame, then
// an "update" when its bytes moved and its gap is over, and the close gives
// the "close" frame. All have one conn_id, and the byte totals do not go
// down. No frame after the close.
func TestNetHeartbeat(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // an upstream that echoes until the client closes
		for {
			up, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer up.Close(); _, _ = io.Copy(up, up) }()
		}
	}()
	sink := &recSink{}
	c := localCapture(t, sink, "default")
	conn := intercept(t, c)(ln.Addr().String())
	defer conn.Close()
	// echo sends n bytes and reads them back, then waits until the flow
	// has counted them.
	sent := int64(0)
	echo := func(n int) {
		t.Helper()
		buf := make([]byte, n)
		if _, err := conn.Write(buf); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		sent += 2 * int64(n)
		waitFor(t, func() bool {
			fl := c.snapshotFlows()
			return len(fl) == 1 && fl[0].bytesIn.Load()+fl[0].bytesOut.Load() == sent
		})
	}
	frames := func() []endpointwire.NetEventFrame {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return append([]endpointwire.NetEventFrame(nil), sink.net...)
	}
	phases := func() (out []string) {
		for _, f := range frames() {
			out = append(out, f.Payload.Phase)
		}
		return out
	}
	t0 := time.Now()
	tick := func(after time.Duration, want ...string) {
		t.Helper()
		c.heartbeatTick(t0.Add(after))
		if got := phases(); !slices.Equal(got, want) {
			t.Fatalf("at %v: phases %v, want %v", after, got, want)
		}
	}
	echo(100)
	// The flow's owner and verdict are resolved after its first bytes.
	waitFor(t, func() bool { c.heartbeatTick(t0); return len(frames()) == 1 })
	tick(0, "open")
	tick(20*time.Second, "open") // no bytes moved
	echo(200)
	tick(5*time.Second, "open") // the gap of 10 s is not over
	tick(10*time.Second, "open", "update")
	echo(300)
	tick(15*time.Second, "open", "update") // the gap is now 20 s
	tick(30*time.Second, "open", "update", "update")
	conn.Close()
	waitFor(t, func() bool { return len(frames()) == 4 })
	c.heartbeatTick(t0.Add(time.Hour))
	all := frames()
	if got := phases(); !slices.Equal(got, []string{"open", "update", "update", "close"}) {
		t.Fatalf("phases %v", got)
	}
	var last int64
	for _, f := range all {
		if f.ConnID == "" || f.ConnID != all[0].ConnID {
			t.Fatalf("conn_id %q, want %q", f.ConnID, all[0].ConnID)
		}
		if n := f.Payload.BytesIn + f.Payload.BytesOut; n < last {
			t.Fatalf("bytes went down: %d after %d", n, last)
		} else {
			last = n
		}
	}
	if last != 2*600 {
		t.Fatalf("close frame has %d bytes, want %d", last, 2*600)
	}
}

// The gap of a connection doubles with each frame up to the limit.
func TestBeatBackoff(t *testing.T) {
	var b beat
	now := time.Now()
	var got []time.Duration
	for i := range 6 {
		b.emitted(now, int64(i))
		got = append(got, b.interval)
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute, time.Minute}
	if !slices.Equal(got, want) {
		t.Fatalf("gaps %v, want %v", got, want)
	}
	if b.due(now.Add(time.Hour), 5) != "" || b.due(now.Add(30*time.Second), 6) != "" || b.due(now.Add(time.Minute), 6) != "update" {
		t.Fatal("due")
	}
}
