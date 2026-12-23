package netcap

import (
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The local layer on diverted UDP flows (QUIC).
// The owner's layer tags the flow's net events, and a local deny drops it.
// A QUIC flow whose bodies the layer wants is refused so the client retries
// over TCP (browsers do this at once when the send fails), where the MITM,
// the learned bypass, uTLS and the key log apply; an HTTP/3 MITM path is not
// needed.

// localDecision computes and records the flow's local verdict (as
// flow.localDecision).
func (f *udpFlow) localDecision(id engine.Identity, host string) profile.FlowDecision {
	f.mu.Lock()
	uid, known, session := f.uid, f.uidKnown, f.sessionID
	f.mu.Unlock()
	l := f.c.layerFor(uid, known)
	if l == nil {
		return profile.FlowDecision{}
	}
	ld := l.Flow(id, host)
	f.mu.Lock()
	f.layer, f.local = l, ld
	if ld.Matched && session != "" && f.localSession == "" {
		f.localSession = session
		f.c.sessions.retain(session, uid, id)
	}
	f.mu.Unlock()
	return ld
}

func (f *udpFlow) setLocal(ld profile.FlowDecision) {
	f.mu.Lock()
	f.local = ld
	f.mu.Unlock()
}

// needsHost reports whether the owner's local profile decides this flow by
// its server name (profile.Layer.NeedsHost), and the profile's id. Body
// capture counts only while the TCP MITM runs, as in steerToTCP.
func (f *udpFlow) needsHost(id engine.Identity) (string, bool) {
	f.mu.Lock()
	l := f.layer
	f.mu.Unlock()
	if l == nil {
		return "", false
	}
	return l.NeedsHost(id, f.c.MITMRunning())
}

// releaseLocal drops the flow's retained session (at close).
func (f *udpFlow) releaseLocal() {
	f.mu.Lock()
	s := f.localSession
	f.localSession = ""
	f.mu.Unlock()
	if s != "" {
		f.c.sessions.release(s)
	}
}

// steerToTCP reports whether to refuse a QUIC flow so its client retries
// over TCP: the local layer wants its bodies (or has a request rule), and
// the TCP MITM would intercept it (MITM on, the host not on the static
// bypass list, and not on the owner's learned bypass, where the retry would
// only be relayed).
func (f *udpFlow) steerToTCP(id engine.Identity, host string, ld profile.FlowDecision) bool {
	if !ld.Matched || (!ld.CaptureBodies && !ld.NeedsMITM) || host == "" {
		return false
	}
	c := f.c
	if !c.MITMRunning() || c.bypass.Load().Matches(host) {
		return false
	}
	if b := c.localBypass.Load(); b != nil && b.For != nil {
		f.mu.Lock()
		uid, known := f.uid, f.uidKnown
		f.mu.Unlock()
		if known {
			if l := b.For(uid); l != nil && l.Has(exeOf(id), host, time.Now()) {
				return false
			}
		}
	}
	return true
}
