package netcap

import "testing"

// The local API's status says "recording" only for an active capture, and
// "starting" for one that starts; the desktop tray tells the user about the
// changes between on and off.
func TestStateRecording(t *testing.T) {
	for _, tc := range []struct {
		state    State
		want     bool
		reason   string
		starting bool
	}{
		{State{Phase: "active"}, true, "", false},
		{State{Phase: "starting"}, false, "network capture is starting", true},
		{State{}, false, "network capture is starting", true},
		// The redirect is missing: no traffic comes to the capture.
		{State{Phase: "degraded", Reason: "nftables table missing"}, false, "network capture degraded: nftables table missing", false},
		{State{Phase: "failed", Reason: "listen tcp: address in use"}, false, "network capture failed: listen tcp: address in use", false},
		{State{Phase: "failed"}, false, "network capture failed", false},
		{State{Phase: "stopped"}, false, "network capture stopped", false},
	} {
		got, reason, starting := tc.state.Recording()
		if got != tc.want || reason != tc.reason || starting != tc.starting {
			t.Errorf("%+v: got (%v, %q, %v), want (%v, %q, %v)", tc.state, got, reason, starting, tc.want, tc.reason, tc.starting)
		}
	}
}
