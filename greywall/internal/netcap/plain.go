package netcap

import (
	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/plainhttp"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A passthrough flow sniffed as plain HTTP
// is read off the relay (plainhttp.Tap) and each round trip becomes an
// HTTP frame for the owner's local store, as a decrypted one would.

// startPlain starts reading a plain HTTP flow whose owner's local layer
// matched it. Call before the relay starts.
func (f *flow) startPlain(id engine.Identity, host, proto string, ld profile.FlowDecision) {
	if proto != "http" || !ld.Matched {
		return
	}
	l := f.getLayer()
	if l == nil {
		return
	}
	f.mu.Lock()
	uid, session := f.uid, f.sessionID
	f.mu.Unlock()
	sink := f.c.sink
	destIP, destPort := f.dst.Addr().String(), int(f.dst.Port())
	tap := plainhttp.NewTap(plainhttp.Options{
		ContentTypes: captureContentTypes,
		DefaultHost:  host,
		MaxBodyBytes: l.MaxBodyBytes(),
		// Bodies as for TLS: the owner's profile wants this
		// host's bodies.
		Bodies: func(h string) bool {
			d := l.Flow(id, h)
			return d.Matched && d.CaptureBodies
		},
		Emit: func(tx plainhttp.Txn) {
			d := l.Flow(id, tx.Host) // a keep-alive flow can name other hosts
			if !d.Matched {
				return
			}
			local := profile.Tag(d.ProfileID, id)
			local.UID = uid
			sink.HTTPTxn(plainhttp.Frame(tx, session, destIP, destPort, local))
		},
	}, 0, func(r plainhttp.StopReason, detail string) {
		logx.Logf(logx.Core, "flow %d: plain HTTP reader stopped (%s: %s); relay continues", f.id, r, detail)
		if r.Failure() {
			f.audit(audit.PlainHTTPStopped, id, host, 0, string(r)+": "+detail)
		}
	})
	f.plain.Store(tap)
	if f.closing.Load() { // closed while starting: close() may have missed it
		tap.Close()
	}
}
