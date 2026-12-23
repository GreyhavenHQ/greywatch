package tlskex

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// MaxBytes bounds what a parser keeps of one direction: past it the parser
// stops with what it has.
const MaxBytes = 32 << 10

// Record and handshake types.
const (
	recChangeCipherSpec = 20
	recAlert            = 21
	recHandshake        = 22
	recAppData          = 23

	hsClientHello       = 1
	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12
	hsServerHelloDone   = 14
)

// Extension types.
const (
	extALPN          = 16
	extPreSharedKey  = 41
	extEarlyData     = 42
	extSupportedVers = 43
	extKeyShare      = 51
	extSupportedGrps = 10
	extECH           = 0xfe0d
)

// hrrRandom is the ServerHello.random of a HelloRetryRequest (RFC 8446 4.1.3).
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var errShort = errors.New("tlskex: short message")

// Client is what a ClientHello offers.
type Client struct {
	MaxVersion uint16   // highest version offered (supported_versions, else legacy_version)
	Groups     []uint16 // supported_groups, in order, without GREASE
	KeyShares  []uint16 // key_share groups, without GREASE
	ALPN       []string
	ECH        bool // encrypted_client_hello extension (real or GREASE)
	EarlyData  bool
}

// Server is what the server's handshake showed.
type Server struct {
	Version uint16 // negotiated version
	Group   uint16 // the group picked (TLS 1.3 key_share; TLS 1.2 ECDHE named curve)
	Cipher  uint16
	HRR     bool // a HelloRetryRequest came first
	PSK     bool // pre_shared_key accepted (TLS 1.3 resumption)
	Cert    *endpointwire.TLSCert
}

// reader is a bounds-checked cursor.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) u8() uint8 {
	if len(r.b) < 1 {
		r.bad = true
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) u16() uint16 {
	if len(r.b) < 2 {
		r.bad = true
		return 0
	}
	v := uint16(r.b[0])<<8 | uint16(r.b[1])
	r.b = r.b[2:]
	return v
}

func (r *reader) u24() int {
	if len(r.b) < 3 {
		r.bad = true
		return 0
	}
	v := int(r.b[0])<<16 | int(r.b[1])<<8 | int(r.b[2])
	r.b = r.b[3:]
	return v
}

func (r *reader) bytes(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.bad = true
		r.b = nil
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) vec8() []byte  { return r.bytes(int(r.u8())) }
func (r *reader) vec16() []byte { return r.bytes(int(r.u16())) }
func (r *reader) vec24() []byte { return r.bytes(r.u24()) }

// ClientHelloRecords reads the ClientHello at the start of a TCP stream (TLS
// records). ok is false when buf does not hold a whole ClientHello or is not
// one.
func ClientHelloRecords(buf []byte) (c *Client, ok bool) {
	msg, ok := firstHandshake(buf, hsClientHello)
	if !ok {
		return nil, false
	}
	c, err := ParseClientHello(msg)
	return c, err == nil
}

// firstHandshake reassembles the first handshake message of a record stream
// and returns it (with its 4-byte header) when it is of type want.
func firstHandshake(buf []byte, want uint8) ([]byte, bool) {
	var hs []byte
	for len(buf) >= 5 {
		if buf[0] != recHandshake {
			return nil, false
		}
		n := int(buf[3])<<8 | int(buf[4])
		if n == 0 || len(buf) < 5+n || len(hs)+n > MaxBytes {
			return nil, false
		}
		hs = append(hs, buf[5:5+n]...)
		buf = buf[5+n:]
		if len(hs) >= 4 {
			if hs[0] != want {
				return nil, false
			}
			size := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+size {
				return hs[:4+size], true
			}
		}
	}
	return nil, false
}

// ParseClientHello parses one ClientHello handshake message (with its
// 4-byte header), as it is in a TLS record or a QUIC CRYPTO frame.
func ParseClientHello(msg []byte) (*Client, error) {
	r := &reader{b: msg}
	if r.u8() != hsClientHello {
		return nil, errors.New("tlskex: not a ClientHello")
	}
	body := r.vec24()
	if r.bad {
		return nil, errShort
	}
	r = &reader{b: body}
	c := &Client{MaxVersion: r.u16()}
	r.bytes(32) // random
	r.vec8()    // legacy_session_id
	r.vec16()   // cipher_suites
	r.vec8()    // legacy_compression_methods
	if r.bad {
		return nil, errShort
	}
	if len(r.b) == 0 {
		return c, nil // no extensions
	}
	exts := &reader{b: r.vec16()}
	for len(exts.b) >= 4 && !exts.bad {
		typ := exts.u16()
		data := &reader{b: exts.vec16()}
		switch typ {
		case extSupportedGrps:
			l := &reader{b: data.vec16()}
			for len(l.b) >= 2 {
				if g := l.u16(); !IsGREASE(g) {
					c.Groups = append(c.Groups, g)
				}
			}
		case extKeyShare:
			l := &reader{b: data.vec16()}
			for len(l.b) >= 4 && !l.bad {
				g := l.u16()
				l.vec16()
				if !l.bad && !IsGREASE(g) {
					c.KeyShares = append(c.KeyShares, g)
				}
			}
		case extSupportedVers:
			l := &reader{b: data.vec8()}
			for len(l.b) >= 2 {
				if v := l.u16(); !IsGREASE(v) && v > c.MaxVersion && v <= VersionTLS13 {
					c.MaxVersion = v
				}
			}
		case extALPN:
			l := &reader{b: data.vec16()}
			for len(l.b) > 0 && !l.bad && len(c.ALPN) < 8 {
				if p := l.vec8(); !l.bad {
					c.ALPN = append(c.ALPN, string(p))
				}
			}
		case extECH:
			c.ECH = true
		case extEarlyData:
			c.EarlyData = true
		}
	}
	if exts.bad {
		return nil, errShort
	}
	return c, nil
}

// ServerParser reads a server's handshake from the start of a TCP stream, a
// copy fed chunk by chunk. It keeps at most MaxBytes and stops at the first
// encrypted record, an alert, or when it has what it needs.
type ServerParser struct {
	buf  []byte // record bytes not yet consumed
	hs   []byte // handshake bytes not yet consumed
	seen int
	done bool
	s    Server
	sh   bool // a (final) ServerHello was parsed
}

// Done reports that the parser needs no more bytes: its Result is final.
func (p *ServerParser) Done() bool { return p.done }

// Result is the server's side, or nil when no ServerHello was read.
func (p *ServerParser) Result() *Server {
	if !p.sh && !p.s.HRR {
		return nil
	}
	s := p.s
	if !p.sh {
		// Only a HelloRetryRequest: its group is what the server asked
		// for, not what it picked. The posture stays unknown.
		s.Version, s.Group = 0, 0
	}
	return &s
}

// Feed adds the next bytes from the server. It returns Done().
func (p *ServerParser) Feed(b []byte) bool {
	if p.done || len(b) == 0 {
		return p.done
	}
	if room := MaxBytes - p.seen; len(b) > room {
		b = b[:room]
	}
	p.seen += len(b)
	p.buf = append(p.buf, b...)
	for !p.done && len(p.buf) >= 5 {
		typ := p.buf[0]
		n := int(p.buf[3])<<8 | int(p.buf[4])
		if typ < recChangeCipherSpec || typ > recAppData || p.buf[1] != 3 || n > 1<<14+2048 {
			p.done = true // not a TLS record
			break
		}
		if len(p.buf) < 5+n {
			break
		}
		payload := p.buf[5 : 5+n]
		p.buf = p.buf[5+n:]
		switch typ {
		case recHandshake:
			if p.sh && p.s.Version == VersionTLS13 {
				p.done = true // TLS 1.3 handshake after the ServerHello is encrypted
				break
			}
			p.hs = append(p.hs, payload...)
			p.messages()
		case recChangeCipherSpec:
			if p.sh {
				// TLS 1.3: a compatibility record, encrypted ones follow.
				// TLS 1.2: what follows is encrypted.
				p.done = true
			}
		default: // alert, application data, garbage
			p.done = true
		}
	}
	if p.seen >= MaxBytes {
		p.done = true
	}
	if p.done {
		p.buf, p.hs = nil, nil
	}
	return p.done
}

// FeedHandshake adds handshake messages without the record layer, in
// order (a QUIC Initial CRYPTO stream; the key-log tier's plaintext
// handshake). It returns Done(): after a TLS 1.3 ServerHello, or a TLS 1.2
// ServerHelloDone.
func (p *ServerParser) FeedHandshake(b []byte) bool {
	if p.done || len(b) == 0 {
		return p.done
	}
	if room := MaxBytes - p.seen; len(b) > room {
		b = b[:room]
	}
	p.seen += len(b)
	p.hs = append(p.hs, b...)
	p.messages()
	if p.seen >= MaxBytes {
		p.done = true
	}
	if p.done {
		p.buf, p.hs = nil, nil
	}
	return p.done
}

// messages consumes the whole handshake messages in p.hs.
func (p *ServerParser) messages() {
	for !p.done && len(p.hs) >= 4 {
		size := int(p.hs[1])<<16 | int(p.hs[2])<<8 | int(p.hs[3])
		if size > MaxBytes {
			p.done = true
			return
		}
		if len(p.hs) < 4+size {
			return
		}
		typ, body := p.hs[0], p.hs[4:4+size]
		p.hs = p.hs[4+size:]
		switch typ {
		case hsServerHello:
			if err := p.serverHello(body); err != nil {
				p.done = true
				return
			}
		case hsCertificate:
			if p.sh {
				p.s.Cert = leafCert(body)
			}
		case hsServerKeyExchange:
			if p.sh && p.s.Group == 0 {
				p.s.Group = skeCurve(body)
			}
		case hsServerHelloDone:
			p.done = true
		default:
			if !p.sh {
				p.done = true // not a server handshake we know
			}
		}
	}
}

func (p *ServerParser) serverHello(body []byte) error {
	r := &reader{b: body}
	legacy := r.u16()
	random := r.bytes(32)
	r.vec8() // legacy_session_id_echo
	cipher := r.u16()
	r.u8() // compression
	if r.bad {
		return errShort
	}
	hrr := bytes.Equal(random, hrrRandom)
	version, group, psk := legacy, uint16(0), false
	if len(r.b) > 0 {
		exts := &reader{b: r.vec16()}
		for len(exts.b) >= 4 && !exts.bad {
			typ := exts.u16()
			data := &reader{b: exts.vec16()}
			switch typ {
			case extSupportedVers:
				version = data.u16()
			case extKeyShare:
				group = data.u16() // HRR: selected_group; else the server's share
			case extPreSharedKey:
				psk = true
			}
		}
		if exts.bad {
			return errShort
		}
	}
	if hrr {
		p.s.HRR = true
		p.s.Group, p.s.Version, p.s.Cipher = group, version, cipher
		return nil // the real ServerHello follows the client's second hello
	}
	p.s.Version, p.s.Cipher, p.s.PSK = version, cipher, psk
	p.s.Group = group
	p.sh = true
	if version >= VersionTLS13 {
		p.done = true // everything after a TLS 1.3 ServerHello is encrypted
	}
	return nil
}

// skeCurve is the named curve of a TLS 1.2 ECDHE ServerKeyExchange (0 when it
// is not ECDHE with a named curve, e.g. DHE).
func skeCurve(body []byte) uint16 {
	r := &reader{b: body}
	if r.u8() != 3 { // named_curve
		return 0
	}
	g := r.u16()
	if r.bad {
		return 0
	}
	return g
}

// leafCert reads the first certificate of a TLS 1.2 Certificate message.
func leafCert(body []byte) *endpointwire.TLSCert {
	r := &reader{b: body}
	list := &reader{b: r.vec24()}
	der := list.vec24()
	if r.bad || list.bad || len(der) == 0 {
		return nil
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	return CertInfo(c)
}

// CertInfo is the wire record of a certificate.
func CertInfo(c *x509.Certificate) *endpointwire.TLSCert {
	if c == nil {
		return nil
	}
	return &endpointwire.TLSCert{
		Key:      keyName(c.PublicKey),
		SigAlg:   c.SignatureAlgorithm.String(),
		Subject:  c.Subject.CommonName,
		Issuer:   issuerName(c),
		NotAfter: c.NotAfter.UnixMilli(),
	}
}

func issuerName(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 && c.Issuer.CommonName != "" {
		return c.Issuer.Organization[0] + " " + c.Issuer.CommonName
	}
	if c.Issuer.CommonName != "" {
		return c.Issuer.CommonName
	}
	return c.Issuer.String()
}

func keyName(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", pub)
}
