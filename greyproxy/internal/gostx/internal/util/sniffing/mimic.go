package sniffing

// The upstream handshake of an
// intercepted connection copies the client's own ClientHello with uTLS, so a
// server that fingerprints TLS (JA3/JA4, e.g. a Cloudflare edge) sees the
// real client (Chromium, Electron, Node) instead of Go's handshake.
//
// Safety net: a host whose mimicked handshake fails goes on a no-mimic list
// for noMimicFor, so the client's retry uses plain crypto/tls. A mimicry
// problem costs one failed attempt per host, not a broken app.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const noMimicFor = time.Hour

// maxNoMimicHosts bounds the no-mimic list. Each failed mimicked handshake
// adds its SNI, and a client picks SNIs freely; without a bound the list
// grows for the life of the daemon.
const maxNoMimicHosts = 4096

var noMimic = &hostUntil{max: maxNoMimicHosts}

// hostUntil maps a host to the time its entry ends. Ended entries are dropped
// on lookup and, when the map is full, on add; a full map with no ended entry
// drops the entry that ends first.
type hostUntil struct {
	mu  sync.Mutex
	max int
	m   map[string]time.Time
}

// active reports whether host has an entry that has not ended at now.
func (l *hostUntil) active(host string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	until, ok := l.m[host]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(l.m, host)
		return false
	}
	return true
}

// add sets host's entry to end at until.
func (l *hostUntil) add(host string, until, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]time.Time{}
	}
	if _, ok := l.m[host]; !ok && len(l.m) >= l.max {
		for h, u := range l.m {
			if !now.Before(u) {
				delete(l.m, h)
			}
		}
		for len(l.m) > 0 && len(l.m) >= l.max {
			var first string
			var firstUntil time.Time
			found := false
			for h, u := range l.m {
				if !found || u.Before(firstUntil) {
					first, firstUntil, found = h, u, true
				}
			}
			delete(l.m, first)
		}
	}
	l.m[host] = until
}

func (l *hostUntil) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

type mimicInfo struct {
	cipher, version uint16
	alpn            string
	err             error
	leaf            *x509.Certificate // the server's leaf
}

// mimicUpstream runs the upstream handshake on cc with the client's
// ClientHello (rawHex: the full TLS record, hex). ok false means "not
// attempted" (no hello, host on the no-mimic list, or the hello could not be
// turned into a spec): the caller uses crypto/tls. ok true with info.err set
// means the mimicked handshake failed on cc.
func (h *Sniffer) mimicUpstream(ctx context.Context, cc net.Conn, cfg *tls.Config, rawHex string) (net.Conn, mimicInfo, bool) {
	host := cfg.ServerName
	if noMimic.active(host, time.Now()) {
		return nil, mimicInfo{}, false
	}
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) == 0 {
		return nil, mimicInfo{}, false
	}
	spec, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).FingerprintClientHello(raw)
	if err != nil {
		return nil, mimicInfo{}, false
	}
	// ALPN must match what we negotiated with the client; a resumption PSK
	// from the client's session with the real server cannot be reused by us.
	exts := spec.Extensions[:0]
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case *utls.ALPNExtension:
			x.AlpnProtocols = append([]string(nil), cfg.NextProtos...)
		case utls.PreSharedKeyExtension, *utls.UtlsPreSharedKeyExtension, *utls.FakePreSharedKeyExtension:
			continue
		}
		exts = append(exts, e)
	}
	spec.Extensions = exts

	uc := utls.UClient(cc, &utls.Config{
		ServerName:         cfg.ServerName,
		NextProtos:         cfg.NextProtos,
		RootCAs:            cfg.RootCAs,
		InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // mirrors the crypto/tls config (no SNI)
	}, utls.HelloCustom)
	if err := uc.ApplyPreset(spec); err != nil {
		return nil, mimicInfo{}, false
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		now := time.Now()
		noMimic.add(host, now.Add(noMimicFor), now)
		return nil, mimicInfo{err: err}, true
	}
	cs := uc.ConnectionState()
	return uc, mimicInfo{cipher: cs.CipherSuite, version: cs.Version, alpn: cs.NegotiatedProtocol, leaf: leafOf(cs.PeerCertificates)}, true
}
