package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// withUDPHostHook swaps the UDP host-write hook for one test, restoring it after.
func withUDPHostHook(t *testing.T, write func(uint64, []byte)) {
	t.Helper()
	orig := hostUDPWriteFn.Load()
	hostUDPWriteFn.Store(write)
	t.Cleanup(func() { hostUDPWriteFn.Store(orig) })
}

// A flow whose Initial classifies as a MITM target routes to the MITM branch: the
// buffered first datagram and every subsequent one land in the QUIC server's
// PacketConn adapter, and the relay path is never used.
func TestUDPFlowRoutesToMITM(t *testing.T) {
	adapter := newUDPPacketConn(9)
	relayCalled := false
	gotSNI := ""
	fs := &udpFlow{id: 9, done: make(chan struct{})}
	fs.classify = func([]byte) (string, bool) { return "api.anthropic.com", true }
	fs.resolveMITM = func(*udpFlow, string) bool { return true }
	fs.mitmStarter = func(f *udpFlow, sni string, buffered [][]byte) {
		gotSNI = sni
		f.mu.Lock()
		f.mode = udpMITM
		f.adapter = adapter
		f.mu.Unlock()
		for _, d := range buffered {
			adapter.Push(d)
		}
	}
	fs.relayStarter = func(*udpFlow, [][]byte) { relayCalled = true }

	fs.onDatagram([]byte("dg1")) // classifies → MITM; dg1 buffered then replayed
	fs.onDatagram([]byte("dg2")) // already MITM → straight to the adapter

	for _, want := range []string{"dg1", "dg2"} {
		buf := make([]byte, 16)
		_ = adapter.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := adapter.ReadFrom(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("adapter read = %q, %v; want %q", buf[:n], err, want)
		}
	}
	if relayCalled {
		t.Fatal("a MITM target must not use the relay path")
	}
	if gotSNI != "api.anthropic.com" {
		t.Fatalf("MITM starter SNI = %q, want api.anthropic.com (threaded from the classifier)", gotSNI)
	}
}

// Traffic that never classifies (non-QUIC, or QUIC without an SNI) falls through
// to transparent relay once the classify buffer cap is hit — exercised end to end
// through openUDPFlow against a local echo upstream.
func TestUDPFlowRoutesToRelayOnCap(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = srv.Close() }()
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := srv.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = srv.WriteToUDP(append([]byte("echo:"), b[:n]...), addr)
		}
	}()

	got := make(chan []byte, 8)
	withUDPHostHook(t, func(id uint64, data []byte) {
		if id == 11 {
			cp := make([]byte, len(data))
			copy(cp, data)
			select {
			case got <- cp:
			default:
			}
		}
	})

	port := srv.LocalAddr().(*net.UDPAddr).Port
	if rc := openUDPFlow(11, nil, "127.0.0.1", port); rc != 0 {
		t.Fatalf("openUDPFlow rc=%d", rc)
	}
	t.Cleanup(func() {
		if fs := lookupUDP(11); fs != nil {
			fs.close()
		}
	})

	// Non-QUIC datagrams never classify; the cap forces the relay decision.
	for i := 0; i < udpClassifyMaxDatagrams; i++ {
		udpDatagram(11, []byte("noise"))
	}

	select {
	case b := <-got:
		if string(b) != "echo:noise" {
			t.Fatalf("relayed reply = %q, want echo:noise", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no reply relayed back after cap-triggered relay")
	}
}

// With no MITM engine configured, the gate declines to intercept (→ relay).
func TestResolveUDPMITM_NoEngine(t *testing.T) {
	withEngine(t, nil)
	fs := &udpFlow{done: make(chan struct{}), identityDone: make(chan struct{})}
	if resolveUDPMITM(fs, "api.anthropic.com") {
		t.Error("no MITM engine configured → resolveUDPMITM must be false")
	}
}

// A datagram for an unknown flow id is dropped, not a panic.
func TestUDPDatagramUnknownFlow(t *testing.T) {
	udpDatagram(999999, []byte("x")) // must not panic
}

// A UDP (QUIC) flow the local layer matched emits one net event at close
// carrying the sniffed domain, protocol "udp", the local tag, byte counts,
// and duration — so QUIC connections show up in the flow list. Mirrors
// TestEmitNetEventMatched (TCP).
func TestUDPFlowEmitsNetEvent(t *testing.T) {
	withLocalEngine(t)
	withLocalLayer(t)
	resetNetEventBuf()

	sid := "com.anthropic.claude"
	fs := &udpFlow{
		id: 5, dstIP: "1.2.3.4", dstPort: 443,
		connID: netConnID("u", 5),
		pid:    1234, pidVersion: 7, uid: localUID,
		openedAt:     time.Now().Add(-50 * time.Millisecond),
		domain:       "claude.ai",
		identityDone: make(chan struct{}),
		done:         make(chan struct{}),
	}
	fs.profile = appProfile{SigningID: &sid}
	fs.bytesIn.Store(48211)
	fs.bytesOut.Store(3122)

	// An open flow: the heartbeat's "open" frame, then the close frame, with
	// one conn_id.
	fs.heartbeat(time.Now())
	fs.emitNetEvent("close")

	frames := drainNetFrames(t)
	if len(frames) != 2 || frames[0].Payload.Phase != "open" || frames[0].ConnID != fs.connID {
		t.Fatalf("got %d net frames (%+v), want open and close", len(frames), frames)
	}
	f := frames[1]
	if f.ConnID != fs.connID || f.ConnID == "" || f.Payload.Phase != "close" {
		t.Errorf("frame carried conn_id=%q phase=%q, want %q and close", f.ConnID, f.Payload.Phase, fs.connID)
	}
	if f.Kind != "net" || !strings.HasSuffix(f.SessionID, ":1234:7") {
		t.Errorf("kind/session = %q/%q, want net/…:1234:7", f.Kind, f.SessionID)
	}
	if f.Local == nil || f.Local.Profile != profile.DefaultID || f.Local.UID != localUID || f.Local.Exe != sid {
		t.Errorf("local tag = %+v", f.Local)
	}
	if f.Payload.Protocol != "udp" || f.Payload.Domain != "claude.ai" {
		t.Errorf("proto/domain = %q/%q, want udp/claude.ai", f.Payload.Protocol, f.Payload.Domain)
	}
	if f.Payload.DestIP != "1.2.3.4" || f.Payload.DestPort != 443 {
		t.Errorf("dest = %s:%d", f.Payload.DestIP, f.Payload.DestPort)
	}
	if f.Payload.BytesIn != 48211 || f.Payload.BytesOut != 3122 {
		t.Errorf("bytes in/out = %d/%d", f.Payload.BytesIn, f.Payload.BytesOut)
	}
	if f.Payload.Result != "observe" || f.Payload.DurationMs < 1 {
		t.Errorf("result/duration = %q/%d", f.Payload.Result, f.Payload.DurationMs)
	}
}

// QUIC net events use the TCP gate: a flow the local layer does not match
// reports nothing, a matched flow reports with the frame's own result
// "observe", and a rule's outcome rides the local tag. QUIC is never blocked
// at connect, so an enforce deny reports deny_unenforceable.
func TestUDPFlowNetEventLocalGate(t *testing.T) {
	const rules = `"rules":[{"signing_id":"com.x"}]`
	cases := []struct {
		name      string
		layer     string // "" = the user has no local layer
		wantFrame bool
		wantRes   string // the local tag's result
		wantRule  string
	}{
		{"no local layer suppressed", ``, false, "", ""},
		{"default profile off suppressed", `{"version":1,"default_profile":{"disabled":true}}`, false, "", ""},
		{
			"host outside the profile's scope suppressed",
			`{"version":1,"profiles":[{"id":"app",` + rules + `,"monitor_hosts":["other.com"]}]}`, false, "", "",
		},
		{"default profile reports", `{"version":1}`, true, "", ""},
		{
			"shadow deny reports would_deny",
			`{"version":1,"profiles":[{"id":"app",` + rules + `,"enforcement_mode":"shadow","default_action":"deny"}]}`,
			true, engine.ResultWouldDeny, "local:app/default",
		},
		{
			"enforce deny reports deny_unenforceable",
			`{"version":1,"profiles":[{"id":"app",` + rules + `,"enforcement_mode":"enforce","access_rules":[{"action":"deny","hosts":["x.com"]}]}]}`,
			true, engine.ResultDenyUnenforceable, "local:app/0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withLocalEngine(t)
			if tc.layer != "" {
				withLayerJSON(t, tc.layer)
			}
			resetNetEventBuf()
			sid := "com.x"
			fs := &udpFlow{
				id: 6, dstIP: "1.2.3.4", dstPort: 443, domain: "x.com", uid: localUID,
				openedAt:     time.Now(),
				identityDone: make(chan struct{}),
				done:         make(chan struct{}),
			}
			fs.profile = appProfile{SigningID: &sid}

			fs.emitNetEvent("close")

			frames := drainNetFrames(t)
			if !tc.wantFrame {
				if len(frames) != 0 {
					t.Fatalf("got %d frames, want none", len(frames))
				}
				return
			}
			if len(frames) != 1 || frames[0].Local == nil {
				t.Fatalf("frames = %+v, want one tagged frame", frames)
			}
			f := frames[0]
			if f.Payload.Result != engine.ResultObserve {
				t.Errorf("frame result = %q, want observe", f.Payload.Result)
			}
			if f.Local.Result != tc.wantRes || f.Local.Rule != tc.wantRule {
				t.Errorf("local tag result/rule = %q/%q, want %q/%q", f.Local.Result, f.Local.Rule, tc.wantRes, tc.wantRule)
			}
		})
	}
}
