package keylog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// Dir is a flow direction.
type Dir int

const (
	ClientToServer Dir = iota
	ServerToClient
)

// ErrNoKeys means the session's keys are not in the index (yet): the bytes
// are kept; call Retry after reading more of the key log.
var ErrNoKeys = errors.New("keylog: session keys not in the key log")

// ErrTooMuchPending means the connection held more undecoded bytes (records
// waiting for keys, a partial handshake message, HTTP framing) than
// MaxPending allows.
var ErrTooMuchPending = errors.New("keylog: too many bytes waiting for keys or a complete message")

// helloRetryRandom marks a HelloRetryRequest (RFC 8446 §4.1.3).
var helloRetryRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

const (
	recChangeCipherSpec = 20
	recAlert            = 21
	recHandshake        = 22
	recApplicationData  = 23

	hsClientHello = 1
	hsServerHello = 2
	hsFinished    = 20
	hsKeyUpdate   = 24

	maxRecord = 16384 + 256
)

type dirState struct {
	raw []byte     // record bytes not processed yet
	key *recordKey // nil until the handshake key is set
	app bool       // key is the traffic key (after Finished)
	hs  []byte     // handshake message reassembly
}

// Conn decrypts one recorded TLS 1.3 connection. Feed it each direction's
// bytes in order; the two directions may arrive in any order relative to
// each other.
type Conn struct {
	keys       func([32]byte) (*Secrets, bool)
	random     [32]byte
	haveRandom bool
	helloDone  bool
	tls13      bool
	ech        bool // the ClientHello offers ECH (maybe GREASE)
	// The key exchange, from the plaintext
	// hellos (and a TLS 1.2 ServerKeyExchange and certificate).
	kexClient *tlskex.Client
	kexServer tlskex.ServerParser
	secrets   *Secrets // the session's, once found
	tried     map[*Secrets]bool
	suite     suite
	dirs      [2]dirState
	http      *httpParser
	err       error
	// Candidates, if set, returns recent sessions of the key log: with ECH
	// accepted the key log names the session by the inner ClientHello's
	// random, which the wire never shows, so the session is found by
	// opening the first encrypted record with each. Used, if
	// set, is told the session the connection took.
	Candidates func() []*Secrets
	Used       func(*Secrets)
	// MaxPending bounds the undecoded bytes held, both directions together:
	// records waiting for keys, partial handshake messages, and HTTP bytes
	// waiting for the rest of a message. Bodies and headers
	// are bounded by Limits.
	MaxPending int
}

// NewConn decrypts with keys from lookup (usually Index.Get).
func NewConn(lookup func([32]byte) (*Secrets, bool), lim Limits) *Conn {
	return &Conn{keys: lookup, http: newHTTPParser(lim), MaxPending: 8 << 20}
}

// Established reports whether both directions decrypt application data.
func (c *Conn) Established() bool {
	return c.err == nil && c.dirs[0].app && c.dirs[1].app
}

// ClientRandom is the session's client random, once the ClientHello is in.
func (c *Conn) ClientRandom() ([32]byte, bool) { return c.random, c.haveRandom }

// Feed adds bytes of one direction and returns the transactions completed
// so far. ErrNoKeys: keep the Conn and Retry later. Any other error is final.
func (c *Conn) Feed(d Dir, data []byte) ([]Txn, error) {
	if c.err != nil {
		return nil, c.err
	}
	st := &c.dirs[d]
	st.raw = append(st.raw, data...)
	return c.Retry()
}

// Retry processes held bytes again (after the key log grew).
func (c *Conn) Retry() ([]Txn, error) {
	if c.err != nil {
		return nil, c.err
	}
	// Server first: its ServerHello names the cipher suite both sides need.
	// Each side can wait on the other (the server's records need the
	// client random), so repeat while either makes progress.
	var wait error
	for pass := 0; pass < 4; pass++ {
		wait = nil
		progressed := false
		for _, d := range []Dir{ServerToClient, ClientToServer} {
			before := len(c.dirs[d].raw)
			err := c.process(d)
			if len(c.dirs[d].raw) != before {
				progressed = true
			}
			if err != nil {
				if errors.Is(err, ErrNoKeys) {
					wait = err
					continue
				}
				c.err = err
				return c.http.take(), err
			}
		}
		if !progressed {
			break
		}
	}
	if c.buffered() > c.MaxPending {
		c.err = ErrTooMuchPending
		return c.http.take(), c.err
	}
	return c.http.take(), wait
}

// buffered is the undecoded bytes the connection holds.
func (c *Conn) buffered() int {
	n := c.http.buffered()
	for d := range c.dirs {
		n += len(c.dirs[d].raw) + len(c.dirs[d].hs)
	}
	return n
}

// Close ends the connection: a response that runs until the connection
// closes is completed, and unfinished exchanges are returned as they are.
func (c *Conn) Close() []Txn { return c.http.close() }

func (c *Conn) process(d Dir) error {
	st := &c.dirs[d]
	for len(st.raw) >= 5 {
		n := int(binary.BigEndian.Uint16(st.raw[3:5]))
		if n > maxRecord {
			return fmt.Errorf("keylog: record of %d bytes", n)
		}
		if len(st.raw) < 5+n {
			return nil
		}
		hdr, body := st.raw[:5], st.raw[5:5+n]
		switch hdr[0] {
		case recChangeCipherSpec, recAlert:
		case recHandshake: // plaintext: ClientHello / ServerHello
			if st.key != nil {
				return errors.New("keylog: plaintext handshake after keys")
			}
			if err := c.handshake(d, st, body, false); err != nil {
				return err
			}
		case recApplicationData:
			if st.key == nil {
				if err := c.setKey(d, st, hdr, body); err != nil {
					return err
				}
			}
			// Known limit: TLS 1.3 early data (0-RTT) is not supported.
			// Its records use CLIENT_EARLY_TRAFFIC_SECRET, so opening
			// them with the handshake key fails and the connection is
			// reported as keylog_error. Browsers send 0-RTT only on
			// resumption to servers that allow it.
			typ, inner, err := st.key.open(hdr, body)
			if err != nil {
				return err
			}
			switch typ {
			case recHandshake:
				if err := c.handshake(d, st, inner, true); err != nil {
					return err
				}
			case recApplicationData:
				if !st.app {
					return errors.New("keylog: application data before Finished")
				}
				if err := c.http.feed(d, inner); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("keylog: record type %d", hdr[0])
		}
		st.raw = st.raw[5+n:]
	}
	if len(st.raw) == 0 {
		st.raw = nil // let a large consumed buffer go
	}
	return nil
}

// setKey installs the direction's handshake key once the ServerHello and the
// session's secrets are known. hdr and body are the direction's first
// encrypted record.
func (c *Conn) setKey(d Dir, st *dirState, hdr, body []byte) error {
	if !c.helloDone || !c.haveRandom {
		return ErrNoKeys // the other direction's hello is not here yet
	}
	if !c.tls13 {
		return ErrUnsupported
	}
	s, err := c.session(d, hdr, body)
	if err != nil {
		return err
	}
	secret := s.ClientHandshake
	if d == ServerToClient {
		secret = s.ServerHandshake
	}
	k, err := newRecordKey(c.suite, secret)
	if err != nil {
		return err
	}
	st.key = k
	return nil
}

func (c *Conn) handshake(d Dir, st *dirState, data []byte, encrypted bool) error {
	st.hs = append(st.hs, data...)
	for len(st.hs) >= 4 {
		n := int(st.hs[1])<<16 | int(st.hs[2])<<8 | int(st.hs[3])
		if len(st.hs) < 4+n {
			return nil
		}
		typ, msg := st.hs[0], st.hs[4:4+n]
		if !encrypted && !c.kexServer.Done() {
			c.kex(d, st.hs[:4+n])
		}
		st.hs = st.hs[4+n:]
		if len(st.hs) == 0 {
			st.hs = nil
		}
		switch {
		case typ == hsClientHello && d == ClientToServer && !encrypted:
			if len(msg) < 34 {
				return errors.New("keylog: short ClientHello")
			}
			if !c.haveRandom {
				copy(c.random[:], msg[2:34])
				c.haveRandom = true
				c.ech = offersECH(msg)
			}
		case typ == hsServerHello && d == ServerToClient && !encrypted:
			if err := c.serverHello(msg); err != nil {
				return err
			}
		case typ == hsFinished && encrypted && !st.app:
			if err := c.switchToTraffic(d, st); err != nil {
				return err
			}
		case typ == hsKeyUpdate && encrypted && st.app:
			k, err := st.key.next()
			if err != nil {
				return err
			}
			st.key = k
		}
	}
	return nil
}

// kex reads one plaintext handshake message (with its header) for the
// key exchange.
func (c *Conn) kex(d Dir, m []byte) {
	if d == ClientToServer {
		if c.kexClient == nil && len(m) > 0 && m[0] == hsClientHello {
			c.kexClient, _ = tlskex.ParseClientHello(m)
		}
		return
	}
	c.kexServer.FeedHandshake(m)
}

// KeyExchange is the connection's key exchange: nil until
// the ClientHello was read; unknown until the server's side is complete.
func (c *Conn) KeyExchange() *endpointwire.TLSInfo {
	if c.kexClient == nil {
		return nil
	}
	var s *tlskex.Server
	if r := c.kexServer.Result(); r != nil && (c.kexServer.Done() || r.Version == 0) {
		s = r
	}
	return tlskex.Info(c.kexClient, s, tlskex.LegPassthrough)
}

// maxECHTries bounds the sessions one ECH connection tries.
const maxECHTries = 4096

// session returns the connection's secrets: by the client random, or for
// an ECH connection the recent session whose key opens the direction's
// first record (hdr, body; nil: by the random only).
func (c *Conn) session(d Dir, hdr, body []byte) (*Secrets, error) {
	if c.secrets != nil {
		return c.secrets, nil
	}
	s, ok := c.keys(c.random)
	if !ok && c.ech && c.Candidates != nil && hdr != nil {
		s, ok = c.trial(d, hdr, body)
	}
	if !ok {
		if s != nil && s.TLS12 {
			return nil, ErrUnsupported
		}
		return nil, ErrNoKeys
	}
	c.secrets, c.tried = s, nil
	if c.Used != nil {
		c.Used(s)
	}
	return s, nil
}

// trial opens the record with the handshake key of each candidate not
// tried yet; the AEAD tag tells the right one.
func (c *Conn) trial(d Dir, hdr, body []byte) (*Secrets, bool) {
	if c.tried == nil {
		c.tried = map[*Secrets]bool{}
	}
	for _, s := range c.Candidates() {
		if c.tried[s] || len(c.tried) >= maxECHTries {
			continue
		}
		c.tried[s] = true
		secret := s.ClientHandshake
		if d == ServerToClient {
			secret = s.ServerHandshake
		}
		k, err := newRecordKey(c.suite, secret)
		if err != nil {
			continue
		}
		if _, _, err := k.open(hdr, body); err == nil {
			return s, true
		}
	}
	return nil, false
}

func (c *Conn) switchToTraffic(d Dir, st *dirState) error {
	s, err := c.session(d, nil, nil)
	if err != nil {
		return err
	}
	secret := s.ClientTraffic
	if d == ServerToClient {
		secret = s.ServerTraffic
	}
	k, err := newRecordKey(c.suite, secret)
	if err != nil {
		return err
	}
	st.key, st.app = k, true
	return nil
}

func (c *Conn) serverHello(msg []byte) error {
	if len(msg) < 38 {
		return errors.New("keylog: short ServerHello")
	}
	var rnd [32]byte
	copy(rnd[:], msg[2:34])
	p := 34
	sidLen := int(msg[p])
	p += 1 + sidLen
	if len(msg) < p+3 {
		return errors.New("keylog: short ServerHello")
	}
	cs := binary.BigEndian.Uint16(msg[p:])
	p += 3 // suite + compression
	tls13 := false
	if len(msg) >= p+2 {
		exts := msg[p+2:]
		for len(exts) >= 4 {
			et, el := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
			if len(exts) < 4+el {
				break
			}
			if et == 0x002b && el == 2 && binary.BigEndian.Uint16(exts[4:]) == 0x0304 {
				tls13 = true
			}
			exts = exts[4+el:]
		}
	}
	if bytes.Equal(rnd[:], helloRetryRandom[:]) {
		return nil // HelloRetryRequest: the real ServerHello follows
	}
	c.tls13 = tls13
	if !tls13 {
		c.helloDone = true
		return nil
	}
	s, ok := suites[cs]
	if !ok {
		return fmt.Errorf("%w: cipher suite %#04x", ErrUnsupported, cs)
	}
	c.suite, c.helloDone = s, true
	return nil
}

// offersECH reports whether a ClientHello carries the
// encrypted_client_hello extension (0xfe0d).
func offersECH(msg []byte) bool {
	p := 34
	if len(msg) < p+1 {
		return false
	}
	p += 1 + int(msg[p]) // session id
	if len(msg) < p+2 {
		return false
	}
	p += 2 + int(binary.BigEndian.Uint16(msg[p:])) // cipher suites
	if len(msg) < p+1 {
		return false
	}
	p += 1 + int(msg[p]) // compression methods
	if len(msg) < p+2 {
		return false
	}
	exts := msg[p+2:]
	for len(exts) >= 4 {
		et, el := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
		if len(exts) < 4+el {
			return false
		}
		if et == 0xfe0d {
			return true
		}
		exts = exts[4+el:]
	}
	return false
}
