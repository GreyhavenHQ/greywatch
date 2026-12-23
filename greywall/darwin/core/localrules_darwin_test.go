package main

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// withRulesLayer installs a local layer whose "editor" profile denies
// pastebin.com and POST to files.example.com (enforce).
func withRulesLayer(t *testing.T) {
	t.Helper()
	f, err := profile.Parse([]byte(`{"version":1,"profiles":[{"id":"editor","rules":[{"signing_id":"com.example.editor"}],
		"enforcement_mode":"enforce","access_rules":[{"action":"deny","hosts":["pastebin.com"]},
		{"action":"deny","hosts":["files.example.com"],"methods":["POST"]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(f, profile.Options{Home: "/Users/dev"})
	if err != nil {
		t.Fatal(err)
	}
	localLayers.Set(localUID, l)
	t.Cleanup(func() { localLayers.Set(localUID, nil) })
}

// A local deny refuses the flow at connect. The net frame's own
// result stays observe; the local tag carries the deny and its rule for the
// local store.
func TestConnectLocalDeny(t *testing.T) {
	resetNetEventBuf()
	withLocalEngine(t)
	withRulesLayer(t)

	// Like localTestFlow, but identityDone stays open: connectAndRelay's
	// identity resolver closes it.
	signing := "com.example.editor"
	fs := newTestFlow(nil)
	fs.uid, fs.pid, fs.pidVersion = localUID, 4242, 7
	// The upstream is dialed before the decision (the client must not see
	// "connected" for a server that cannot be reached), so the server must
	// answer the connect; the deny closes that connection with no byte sent.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upLn.Close() })
	upGot := make(chan int, 1)
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			upGot <- -1
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		upGot <- int(n)
	}()
	upAddr := upLn.Addr().(*net.TCPAddr)
	fs.dstIP, fs.dstPort = upAddr.IP.String(), upAddr.Port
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
	go func() { // client bytes -> the flow's inbound queue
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
				return
			}
		}
	}()
	closed := make(chan struct{})
	withHostHooks(t, func(uint64, []byte) {}, func(uint64) { close(closed); _ = svc.Close() })
	relayDone := make(chan struct{})
	go func() { fs.connectAndRelay(nil); close(relayDone) }()
	t.Cleanup(func() {
		select {
		case <-relayDone:
		case <-time.After(2 * time.Second):
			t.Error("connectAndRelay did not return")
		}
	})

	tconn := tls.Client(raw, &tls.Config{ServerName: "pastebin.com", InsecureSkipVerify: true}) //nolint:gosec // the flow is refused before any server answers
	_ = tconn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tconn.Handshake(); err == nil {
		t.Fatal("handshake succeeded: flow not refused")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("flow not closed")
	}
	<-relayDone
	if n := <-upGot; n != 0 {
		t.Fatalf("the denied flow sent %d bytes to the server (-1 = no connect)", n)
	}
	frames := drainNetFrames(t)
	if len(frames) != 1 {
		t.Fatalf("frames = %+v", frames)
	}
	f := frames[0]
	if f.Payload.Result != engine.ResultObserve || f.Payload.BytesIn != 0 {
		t.Fatalf("frame: %+v", f)
	}
	if f.Local == nil || f.Local.Result != engine.ResultDeny || f.Local.Rule != "local:editor/0" {
		t.Fatalf("local tag: %+v", f.Local)
	}
	releaseSession(sessionID(fs.pid, fs.pidVersion))
}

// A profile with a request rule needs MITM even without capture_bodies; the
// hold check names the local rule.
func TestLocalRequestRuleWantsMITM(t *testing.T) {
	withLocalEngine(t)
	withRulesLayer(t)
	fs := localTestFlow("com.example.editor")
	ld := fs.resolveLocal("files.example.com")
	if !ld.NeedsMITM || ld.CaptureBodies {
		t.Fatalf("decision: %+v", ld)
	}
	id := fs.getProfile().engineIdentity()
	hold := localHold(localUID, id)
	if ref := hold("files.example.com", "POST", "/up"); ref != "local:editor/1" {
		t.Fatalf("POST ref %q", ref)
	}
	if ref := hold("files.example.com", "GET", "/x"); ref != "" {
		t.Fatalf("GET ref %q", ref)
	}
	releaseSession(sessionID(fs.pid, fs.pidVersion))
}
