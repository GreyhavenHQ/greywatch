package main

import (
	"github.com/GreyhavenHQ/greywatch/greywall/internal/plainhttp"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A passthrough flow sniffed as plain HTTP
// is read off the relay (plainhttp.Tap, shared with netcap) and each round
// trip becomes an HTTP frame for the owner's local store, as a decrypted
// one would. The host's writer dissects them (an AI call over plain HTTP
// too).

// startPlain starts reading a plain HTTP flow whose owner's local layer
// matched it. Call before the pumps start.
func (fs *flowState) startPlain(host, proto string, ld profile.FlowDecision) {
	if proto != "http" || !ld.Matched {
		return
	}
	l := localLayers.Get(fs.uid)
	if l == nil {
		return
	}
	id := fs.getProfile().engineIdentity()
	verified := fs.getProfileCdhash() != ""
	uid, session := fs.uid, sessionID(fs.pid, fs.pidVersion)
	tap := plainhttp.NewTap(plainhttp.Options{
		ContentTypes: plainhttp.DefaultContentTypes, // the engine config's allowlist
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
			local := verifiedTag(profile.Tag(d.ProfileID, id), verified)
			local.UID = uid
			appendHTTPTxn(plainhttp.Frame(tx, session, fs.dstIP, fs.dstPort, local))
		},
	}, 0, func(r plainhttp.StopReason, detail string) {
		logf(catCore, "flow %d: plain HTTP reader stopped (%s: %s); relay continues", fs.id, r, detail)
		if r.Failure() {
			auditFlow(audit.PlainHTTPStopped, uid, id, host, string(r)+": "+detail)
		}
	})
	fs.plain.Store(tap)
	select {
	case <-fs.done: // closed while starting: close() may have missed it
		tap.Close()
	default:
	}
}
