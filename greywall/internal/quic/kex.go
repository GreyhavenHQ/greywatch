package quic

import (
	"crypto/tls"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// The key exchange of a passthrough QUIC
// flow. The server's Initial packets are protected with keys from the
// client's original Destination Connection ID, like the client's, so the
// ServerHello is readable without a secret.

// Bounds: the server datagrams read for the ServerHello, the client
// datagrams read after classification for a ClientHello that classification
// did not need whole, and the CRYPTO bytes a sniffer keeps out of order.
const (
	maxServerInitials = 8
	maxClientInitials = 8
	maxFragBytes      = 16 << 10
)

// ServerSniffer reads the ServerHello from a server's Initial packets. Not
// safe for concurrent use (Kex locks it).
type ServerSniffer struct {
	dcid      []byte
	frags     map[uint64][]byte
	fragBytes int
	next      uint64 // CRYPTO bytes handed to the parser so far
	seen      int
	p         tlskex.ServerParser
	done      bool
}

// NewServerSniffer starts reading the server's side of the connection whose
// client Initial had Destination Connection ID dcid (Sniffer.DCID); nil when
// dcid is unknown.
func NewServerSniffer(dcid []byte) *ServerSniffer {
	if len(dcid) == 0 {
		return nil
	}
	return &ServerSniffer{dcid: append([]byte(nil), dcid...), frags: map[uint64][]byte{}}
}

// Feed reads one server datagram. It returns true once it needs no more;
// then it keeps only its result.
func (s *ServerSniffer) Feed(dg []byte) bool {
	if s == nil || s.done {
		return true
	}
	s.seen++
	if pt, ok := decryptInitial(dg, s.dcid, "server in"); ok {
		for _, f := range serverCryptoFragments(pt) {
			if _, dup := s.frags[f.off]; dup || f.off < s.next || s.fragBytes+len(f.data) > maxFragBytes {
				continue
			}
			s.frags[f.off] = f.data
			s.fragBytes += len(f.data)
		}
		s.drain()
	}
	if s.seen >= maxServerInitials {
		s.done = true
	}
	if s.done {
		s.frags, s.fragBytes = nil, 0
	}
	return s.done
}

// drain hands the contiguous CRYPTO bytes to the parser.
func (s *ServerSniffer) drain() {
	offs := make([]uint64, 0, len(s.frags))
	for o := range s.frags {
		offs = append(offs, o)
	}
	sort.Slice(offs, func(a, b int) bool { return offs[a] < offs[b] })
	for _, o := range offs {
		if o > s.next {
			break
		}
		d := s.frags[o]
		delete(s.frags, o)
		s.fragBytes -= len(d)
		if end := o + uint64(len(d)); end > s.next {
			if s.p.FeedHandshake(d[s.next-o:]) {
				s.done = true
			}
			s.next = end
		}
	}
}

// Server is what the ServerHello showed (nil: not read).
func (s *ServerSniffer) Server() *tlskex.Server {
	if s == nil {
		return nil
	}
	return s.p.Result()
}

// isRetry reports a QUIC v1 Retry packet (long header, type 3): the client
// starts again with a new Destination Connection ID, which keys the
// server's Initial packets from then on.
func isRetry(dg []byte) bool {
	return len(dg) >= 5 && dg[0]&0x80 != 0 && dg[0]&0x30 == 0x30 &&
		dg[1] == 0 && dg[2] == 0 && dg[3] == 0 && dg[4] == 1
}

// Kex follows one QUIC flow's key exchange: the client's
// Initial flight (from the classifying sniffer, then the later client
// datagrams until the ClientHello is whole), and the server's Initial
// packets (passthrough) or the upstream connection's TLS state (MITM). Its
// methods are safe for concurrent use (a relay can have two reply readers
// for a moment after an upstream reconnect). A nil *Kex is a no-op.
type Kex struct {
	mu         sync.Mutex
	client     *Sniffer       // until the ClientHello is whole or the bound
	clientSeen int            // client datagrams fed after classification
	hello      *tlskex.Client // the parsed ClientHello
	server     *ServerSniffer // passthrough; nil once done
	result     *tlskex.Server
	retry      bool // a Retry came: the next client Initial gives the new keys
	upstream   bool // MITM: the server side comes from Upstream
	info       atomic.Pointer[endpointwire.TLSInfo]
	// Fast paths: nothing more to read from that side.
	clientIdle, serverIdle atomic.Bool
}

// idleLocked updates the fast paths.
func (k *Kex) idleLocked() {
	k.clientIdle.Store(k.client == nil && !k.retry)
	k.serverIdle.Store(k.server == nil)
}

// NewKex starts following a flow from its classifying sniffer; nil when the
// sniffer read no QUIC v1 Initial.
func NewKex(s *Sniffer) *Kex {
	if s == nil || s.DCID() == nil {
		return nil
	}
	k := &Kex{client: s, server: NewServerSniffer(s.DCID())}
	k.mu.Lock()
	k.helloLocked()
	k.idleLocked()
	k.mu.Unlock()
	return k
}

// helloLocked parses the ClientHello once it is whole and drops the client
// sniffer then (or at the bound).
func (k *Kex) helloLocked() {
	if k.client == nil {
		return
	}
	if ch := k.client.ClientHello(); ch != nil {
		k.hello, _ = tlskex.ParseClientHello(ch)
		k.client = nil
	} else if k.clientSeen >= maxClientInitials {
		k.client = nil
	}
	k.storeLocked()
}

func (k *Kex) storeLocked() {
	if k.hello == nil {
		return
	}
	leg := tlskex.LegPassthrough
	if k.upstream {
		leg = tlskex.LegMITMGo
	}
	k.info.Store(tlskex.Info(k.hello, k.result, leg))
}

// Client feeds a client datagram sent after classification.
func (k *Kex) Client(dg []byte) {
	if k == nil || k.clientIdle.Load() {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.idleLocked()
	if k.retry && IsInitial(dg) && k.server != nil {
		if d := initialDCID(dg); len(d) > 0 {
			k.server = NewServerSniffer(d)
			k.retry = false
		}
	}
	if k.client == nil {
		return
	}
	k.clientSeen++
	k.client.Feed(dg)
	k.helloLocked()
}

// Server feeds a server datagram (passthrough).
func (k *Kex) Server(dg []byte) {
	if k == nil || k.serverIdle.Load() {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.idleLocked()
	if k.server == nil {
		return
	}
	if isRetry(dg) {
		k.retry = true
		return
	}
	done := k.server.Feed(dg)
	if r := k.server.Server(); r != nil {
		k.result = r
		k.storeLocked()
	}
	if done {
		k.server = nil
	}
}

// Upstream takes the server side from an intercepted flow's upstream
// connection, which quic-go (crypto/tls) dialed with its own offer.
func (k *Kex) Upstream(cs tls.ConnectionState) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.idleLocked()
	k.server, k.upstream = nil, true
	k.result = &tlskex.Server{Version: cs.Version, Group: uint16(cs.CurveID), Cipher: cs.CipherSuite, PSK: cs.DidResume}
	if len(cs.PeerCertificates) > 0 {
		k.result.Cert = tlskex.CertInfo(cs.PeerCertificates[0])
	}
	k.storeLocked()
}

// Info is the flow's record so far (nil until the ClientHello was read).
func (k *Kex) Info() *endpointwire.TLSInfo {
	if k == nil {
		return nil
	}
	return k.info.Load()
}

// serverCryptoFragments is cryptoFragments for a server Initial, which
// carries ACK frames before its CRYPTO frame.
func serverCryptoFragments(pt []byte) []cryptoFragment {
	var frags []cryptoFragment
	for i := 0; i < len(pt); {
		switch t := pt[i]; t {
		case 0x00, 0x01: // PADDING, PING
			i++
		case 0x02, 0x03: // ACK, ACK_ECN
			i++
			n := 4 // largest, delay, range count, first range
			var count uint64
			for k := 0; k < n; k++ {
				v, l := readQUICVarint(pt[i:])
				if l == 0 {
					return frags
				}
				if k == 2 {
					count = v
				}
				i += l
			}
			if count > uint64(len(pt)) {
				return frags
			}
			extra := int(count) * 2 //nolint:gosec // bounded above
			if t == 0x03 {
				extra += 3
			}
			for k := 0; k < extra; k++ {
				_, l := readQUICVarint(pt[i:])
				if l == 0 {
					return frags
				}
				i += l
			}
		case 0x06: // CRYPTO
			rest := cryptoFragments(pt[i:])
			if len(rest) == 0 {
				return frags
			}
			// cryptoFragments reads consecutive CRYPTO frames and stops at the
			// next other frame; a server Initial has nothing after them that
			// matters here.
			return append(frags, rest...)
		default:
			return frags
		}
	}
	return frags
}
