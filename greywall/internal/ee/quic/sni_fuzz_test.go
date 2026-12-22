package quic

import (
	"bytes"
	"testing"
)

// The QUIC Initial parser runs on attacker-controlled network datagrams (a
// panic would crash the system extension — DoS). Deterministic malformed inputs
// that probe the header/varint/frame/ClientHello bounds must never panic.
func TestQUICParserMalformedNoPanic(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x00},                               // one byte, short header
		{0x40, 0x00, 0x01, 0x02},             // short header
		{0xc0},                               // long header, truncated version
		{0xc0, 0x00, 0x00, 0x00, 0x01},       // v1, truncated at DCID len
		{0xc0, 0x00, 0x00, 0x00, 0x02, 0},    // non-v1 version
		{0xc0, 0x00, 0x00, 0x00, 0x01, 0xff}, // DCID len 255, no data
		{0xc0, 0, 0, 0, 1, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0xff},       // SCID len 255, no data
		{0xc0, 0, 0, 0, 1, 0x00, 0x00, 0xc0, 0, 0, 0, 0, 0, 0, 0x01}, // 8-byte (huge) token varint, no token
		{0xc0, 0, 0, 0, 1, 0x00, 0x00, 0x00, 0x44},                   // length varint claims 68 bytes, none present
		bytes.Repeat([]byte{0xff}, 64),
		bytes.Repeat([]byte{0xc3}, 2048),
		append([]byte{0xc3, 0, 0, 0, 1, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00, 0x44}, make([]byte, 300)...),
	}
	for i, c := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("ParseInitialSNI panicked on case %d (%d bytes): %v", i, len(c), r)
				}
			}()
			_, _ = ParseInitialSNI(c)
			_, _ = NewSniffer().Feed(c)
		}()
	}
}

// The ClientHello extension walk must not overread on truncated / malformed
// handshake bytes.
func TestClientHelloSNIMalformedNoPanic(t *testing.T) {
	cases := [][]byte{
		nil,
		{0x01},                   // type only
		{0x01, 0x00, 0x00, 0x05}, // declares 5 body bytes, none present
		{0x02, 0, 0, 0},          // not a ClientHello
		append([]byte{0x01, 0, 0, 0}, make([]byte, 40)...),                                 // version+random only, truncated
		append([]byte{0x01, 0, 0x02, 0x00, 0x03, 0x03}, bytes.Repeat([]byte{0xff}, 60)...), // garbage extensions
	}
	for i, c := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("quicClientHelloSNI panicked on case %d: %v", i, r)
				}
			}()
			_, _ = quicClientHelloSNI(c)
		}()
	}
}

// FuzzParseQUICInitialSNI hammers the whole parse chain (decrypt → CRYPTO
// reassembly → ClientHello → SNI) with coverage-guided random datagrams; the
// contract is simply "never panic".
func FuzzParseQUICInitialSNI(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xc0, 0x00, 0x00, 0x00, 0x01})
	f.Add(append([]byte{0xc3, 0, 0, 0, 1, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00, 0x44}, make([]byte, 300)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseInitialSNI(data)
		s := NewSniffer()
		_, _ = s.Feed(data)
		_, _ = s.Feed(data) // fold twice — exercise the fragment reassembly path
	})
}
