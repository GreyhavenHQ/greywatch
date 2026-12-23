package netcap

import (
	"fmt"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/mitm"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// localUDPCapture is a capture whose owner (uid 4242) has the given local
// layer.
func localUDPCapture(t *testing.T, sink *recSink, layerJSON string, mitmOn bool) *Capture {
	t.Helper()
	c, err := New(Options{ProxyPort: 1}, selfResolver{}, uidProcs{uid: 4242, ok: true}, nil, sink)
	if err != nil {
		t.Fatal(err)
	}
	setLayer(t, c, 4242, layerJSON)
	if mitmOn {
		certPEM, keyPEM, err := mitm.GenerateCA()
		if err != nil {
			t.Fatal(err)
		}
		c.SetMITMCA(certPEM, keyPEM)
		if err := c.EnableMITM(); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func setLayer(t *testing.T, c *Capture, owner uint32, layerJSON string) {
	t.Helper()
	l := compileLayer(t, layerJSON)
	c.SetLocalLayers(func(uid uint32) *profile.Layer {
		if uid == owner {
			return l
		}
		return nil
	})
}

func netFrames(s *recSink) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.net)
}

// QUIC that the local layer wants bodies of is refused so the
// client retries over TCP (the MITM's path); with MITM off it is handed
// back and reported, tagged with the owner.
func TestUDPLocalSteersToTCP(t *testing.T) {
	layer := fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"capture_bodies":true,"body_hosts":["api.example.test"]}]}`, selfPath)
	for _, mitmOn := range []bool{true, false} {
		sink := &recSink{}
		c := localUDPCapture(t, sink, layer, mitmOn)
		up := newUDPEcho(t)
		ctl := &fakeControl{}
		c.OpenUDP(5, clientAddr, up.addr(), selfHint(), (&replies{}).fn, ctl)
		for _, dg := range quicFlight(t, "api.example.test") {
			c.UDPDatagram(5, dg)
		}
		if mitmOn {
			waitFor(t, func() bool { _, _, b := ctl.snapshot(); return b == 1 })
			if c.Status().UDPSteered != 1 || up.received() != 0 {
				t.Fatalf("steer: %+v, upstream got %d", c.Status(), up.received())
			}
			c.CloseUDP(5)
			waitQuiet()
			if n := netFrames(sink); n != 0 {
				t.Errorf("steered flow reported: %d net events", n)
			}
			continue
		}
		waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
		c.CloseUDP(5)
		waitFor(t, func() bool { return netFrames(sink) >= 1 })
		sink.mu.Lock()
		f := sink.net[0]
		sink.mu.Unlock()
		if f.Local == nil || f.Local.UID != 4242 || f.Local.Profile != "self" || f.Payload.Domain != "api.example.test" || f.Payload.Protocol != "udp" {
			t.Fatalf("MITM off: frame %+v local %+v", f.Payload, f.Local)
		}
		if c.Status().UDPSteered != 0 {
			t.Fatal("steered with MITM off")
		}
	}
}

// A flow with no server name (one datagram that is not a QUIC v1 Initial,
// then the handshake on the released flow) would skip the host rules and
// the body hosts. A profile that decides by name refuses it; one that does
// not gets it handed back.
func TestUDPLocalHostless(t *testing.T) {
	rules := `"enforcement_mode":"enforce","access_rules":[{"action":"deny","hosts":["blocked.example.test"]}]`
	bodies := `"capture_bodies":true,"body_hosts":["api.example.test"]`
	for _, tc := range []struct {
		name, profile   string
		mitmOn, refused bool
	}{
		{"host rule in enforce mode", rules, false, true},
		{"host rule in shadow mode", `"enforcement_mode":"shadow","access_rules":[{"action":"deny","hosts":["blocked.example.test"]}]`, false, false},
		{"bodies, MITM on", bodies, true, true},
		{"bodies, MITM off", bodies, false, false},
		{"neither", `"capture_bodies":false`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recSink{}
			layer := fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],%s}]}`, selfPath, tc.profile)
			c := localUDPCapture(t, sink, layer, tc.mitmOn)
			up := newUDPEcho(t)
			ctl := &fakeControl{}
			c.OpenUDP(8, clientAddr, up.addr(), selfHint(), (&replies{}).fn, ctl)
			c.UDPDatagram(8, []byte("not an initial"))
			if !tc.refused {
				waitFor(t, func() bool { _, rel, _ := ctl.snapshot(); return rel == 1 })
				if st := c.Status(); st.UDPHostless != 0 {
					t.Fatalf("refused: %+v", st)
				}
				return
			}
			waitFor(t, func() bool { _, _, b := ctl.snapshot(); return b == 1 })
			if s, rel, _ := ctl.snapshot(); len(s) != 0 || rel != 0 || up.received() != 0 || c.Status().UDPHostless != 1 {
				t.Fatalf("sent %d released %d upstream %d status %+v", len(s), rel, up.received(), c.Status())
			}
			c.CloseUDP(8)
			waitFor(t, func() bool { return netFrames(sink) >= 1 })
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if f := sink.net[0]; f.Local == nil || f.Local.Result != "deny" || f.Local.Profile != "self" {
				t.Fatalf("frame %+v local %+v", f.Payload, f.Local)
			}
		})
	}
}

// A local deny drops the QUIC flow; its net event carries the local result.
func TestUDPLocalDeny(t *testing.T) {
	sink := &recSink{}
	layer := fmt.Sprintf(`{"version":1,"profiles":[{"id":"self","rules":[{"path":%q}],"enforcement_mode":"enforce","default_action":"deny"}]}`, selfPath)
	c := localUDPCapture(t, sink, layer, false)
	up := newUDPEcho(t)
	ctl := &fakeControl{}
	c.OpenUDP(6, clientAddr, up.addr(), selfHint(), (&replies{}).fn, ctl)
	for _, dg := range quicFlight(t, "blocked.example.test") {
		c.UDPDatagram(6, dg)
	}
	waitFor(t, func() bool { _, _, b := ctl.snapshot(); return b == 1 })
	if s, rel, _ := ctl.snapshot(); len(s) != 0 || rel != 0 || up.received() != 0 {
		t.Fatalf("denied flow left: sent %d released %d upstream %d", len(s), rel, up.received())
	}
	c.CloseUDP(6)
	waitFor(t, func() bool { return netFrames(sink) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	f := sink.net[0]
	if f.Local == nil || f.Local.Result != "deny" || f.Local.Rule != "local:self/default" || f.Payload.Result == "deny" {
		t.Fatalf("frame %+v local %+v", f.Payload, f.Local)
	}
}
