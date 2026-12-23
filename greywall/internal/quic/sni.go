// Package quic holds the QUIC pieces the endpoints share: reading the SNI
// from a client's Initial flight (RFC 9001 Initial keys come from the
// Destination Connection ID, so no secret is needed) to classify a diverted UDP
// flow before deciding whether to intercept it.
package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sort"

	"golang.org/x/crypto/hkdf"
)

// QUIC v1 (RFC 9000/9001). Only v1 is parsed for routing; other versions fall
// back to "no SNI" (treated as non-target → transparent relay).
const quicVersion1 = 0x00000001

// quicV1InitialSalt is the fixed salt for deriving QUIC v1 Initial secrets
// (RFC 9001 §5.2). Initial packets are protected with keys derived from this
// public salt and the client's Destination Connection ID, so their ClientHello —
// and thus the SNI — is readable without any negotiated secret.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// ParseInitialSNI extracts the TLS SNI from a single QUIC v1 Initial
// datagram. Convenience for the case where the ClientHello fits in one packet;
// clients that pad/fragment their ClientHello across several Initials (common —
// see Sniffer) need the multi-datagram sniffer instead. Returns ok=false
// for anything it can't classify so callers treat "unknown" as non-target.
func ParseInitialSNI(datagram []byte) (string, bool) {
	if sni, _ := NewSniffer().Feed(datagram); sni != "" {
		return sni, true
	}
	return "", false
}

// IsInitial reports whether datagram is a QUIC v1 Initial (long header,
// version 1, packet type 0): the only packet Sniffer can read a name from.
// Anything else (another protocol on the port, a QUIC packet mid-connection,
// another version) is decided without one at once rather than buffered.
func IsInitial(datagram []byte) bool {
	return len(datagram) >= 5 && datagram[0]&0x80 != 0 && datagram[0]&0x30 == 0 &&
		binary.BigEndian.Uint32(datagram[1:5]) == quicVersion1
}

// Sniffer reassembles a client's Initial CRYPTO stream across one or more
// datagrams (QUIC clients routinely fragment a padded ClientHello) and reports
// the SNI once enough of the ClientHello is contiguous. One sniffer per UDP flow.
type Sniffer struct {
	frags map[uint64][]byte // CRYPTO offset -> data (deduped by offset)
	// The first Initial's Destination Connection
	// ID (it keys the server's Initial packets too).
	dcid []byte
}

func NewSniffer() *Sniffer {
	return &Sniffer{frags: map[uint64][]byte{}}
}

// Feed decrypts one Initial datagram, folds in its CRYPTO fragments, and tries to
// read the SNI from the contiguous ClientHello prefix so far. done=true means
// classification is settled — SNI found, or the ClientHello fully assembled
// without one; done=false means Feed the next datagram of the flight.
func (s *Sniffer) Feed(datagram []byte) (sni string, done bool) {
	pt, ok := decryptQUICInitial(datagram)
	if !ok {
		return "", false
	}
	if s.dcid == nil {
		s.dcid = append([]byte{}, initialDCID(datagram)...)
	}
	for _, f := range cryptoFragments(pt) {
		if _, dup := s.frags[f.off]; !dup {
			s.frags[f.off] = f.data
		}
	}
	ch := s.contiguousPrefix()
	if name, ok := quicClientHelloSNI(ch); ok {
		return name, true
	}
	return "", clientHelloComplete(ch)
}

// ClientHello is the whole ClientHello handshake message, once the Initial
// flight holds it; nil before.
func (s *Sniffer) ClientHello() []byte {
	if ch := s.contiguousPrefix(); clientHelloComplete(ch) {
		size := int(ch[1])<<16 | int(ch[2])<<8 | int(ch[3])
		return ch[:4+size]
	}
	return nil
}

// DCID is the client's original Destination Connection ID (nil before an
// Initial was read).
func (s *Sniffer) DCID() []byte { return s.dcid }

// contiguousPrefix concatenates the buffered CRYPTO fragments from offset 0 up to
// the first gap, tolerating overlaps.
func (s *Sniffer) contiguousPrefix() []byte {
	offs := make([]uint64, 0, len(s.frags))
	for o := range s.frags {
		offs = append(offs, o)
	}
	sort.Slice(offs, func(a, b int) bool { return offs[a] < offs[b] })
	var out []byte
	var next uint64
	for _, o := range offs {
		if o > next {
			break // gap
		}
		d := s.frags[o]
		if o+uint64(len(d)) <= next {
			continue // fully overlapped by what we already have
		}
		out = append(out, d[next-o:]...)
		next = o + uint64(len(d))
	}
	return out
}

// clientHelloComplete reports whether ch holds the whole ClientHello handshake
// message (so a missing SNI is final, not just not-yet-arrived).
func clientHelloComplete(ch []byte) bool {
	if len(ch) < 4 {
		return false
	}
	declared := int(ch[1])<<16 | int(ch[2])<<8 | int(ch[3])
	return len(ch) >= 4+declared
}

// readQUICVarint decodes a QUIC variable-length integer (RFC 9000 §16); the top
// two bits of the first byte give the encoded length (1/2/4/8 bytes). Returns the
// value and bytes consumed, or n=0 if truncated.
func readQUICVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	length := 1 << (b[0] >> 6)
	if len(b) < length {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, length
}

// hkdfExpandLabel implements TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1) with the
// QUIC "tls13 " prefix and an empty context.
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 3+len(full)+1)
	info = append(info, byte(length>>8), byte(length), byte(len(full))) //nolint:gosec // lengths are small constants (<= 32, labels < 255)
	info = append(info, full...)
	info = append(info, 0) // empty context
	out := make([]byte, length)
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, secret, info), out)
	return out
}

// decryptQUICInitial removes header protection and AEAD-decrypts a client's
// v1 Initial packet, returning the frame payload.
func decryptQUICInitial(dg []byte) ([]byte, bool) {
	return decryptInitial(dg, nil, "client in")
}

// initialDCID is the Destination Connection ID of a long-header packet.
func initialDCID(dg []byte) []byte {
	if len(dg) < 6 {
		return nil
	}
	n := int(dg[5])
	if 6+n > len(dg) {
		return nil
	}
	return dg[6 : 6+n]
}

// decryptInitial decrypts the first (coalesced packets follow it) v1 Initial
// packet of dg. keyDCID is the connection ID the Initial keys come from (nil:
// the packet's own DCID, as in the client's first flight); label picks the
// side ("client in" or "server in", RFC 9001 §5.2).
func decryptInitial(dg, keyDCID []byte, label string) ([]byte, bool) {
	if len(dg) < 7 || dg[0]&0x80 == 0 { // long header form required
		return nil, false
	}
	if binary.BigEndian.Uint32(dg[1:5]) != quicVersion1 {
		return nil, false
	}
	if (dg[0]&0x30)>>4 != 0 { // long-header packet type: Initial == 0
		return nil, false
	}
	off := 5
	if off >= len(dg) {
		return nil, false
	}
	dcidLen := int(dg[off])
	off++
	if off+dcidLen > len(dg) {
		return nil, false
	}
	dcid := dg[off : off+dcidLen]
	off += dcidLen
	if off >= len(dg) {
		return nil, false
	}
	scidLen := int(dg[off])
	off++
	off += scidLen
	if off > len(dg) {
		return nil, false
	}
	tokenLen, n := readQUICVarint(dg[off:])
	if n == 0 || tokenLen > uint64(len(dg)) { // bound before int(): a 2^62 varint must not wrap
		return nil, false
	}
	off += n + int(tokenLen) //nolint:gosec // bounded by len(dg) above
	if off > len(dg) {
		return nil, false
	}
	length, n := readQUICVarint(dg[off:])
	if n == 0 || length > uint64(len(dg)) {
		return nil, false
	}
	off += n
	pnOffset := off
	if pnOffset+int(length) > len(dg) || int(length) < 20 { //nolint:gosec // bounded by len(dg) above; pn(≥1) + tag(16) + data
		return nil, false
	}

	// Derive the Initial secret + protection keys from the DCID.
	if keyDCID != nil {
		dcid = keyDCID
	}
	initialSecret := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	clientSecret := hkdfExpandLabel(initialSecret, label, 32)
	key := hkdfExpandLabel(clientSecret, "quic key", 16)
	iv := hkdfExpandLabel(clientSecret, "quic iv", 12)
	hp := hkdfExpandLabel(clientSecret, "quic hp", 16)

	// Header protection: AES-ECB(hp, sample) → mask; sample starts 4 bytes past pn.
	sampleOff := pnOffset + 4
	if sampleOff+16 > len(dg) {
		return nil, false
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, false
	}
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, dg[sampleOff:sampleOff+16])

	firstByte := dg[0] ^ (mask[0] & 0x0f) // long header: low 4 bits protected
	pnLen := int(firstByte&0x03) + 1
	if pnOffset+pnLen > len(dg) {
		return nil, false
	}
	pnBytes := make([]byte, pnLen)
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pnBytes[i] = dg[pnOffset+i] ^ mask[1+i] //nolint:gosec // i < pnLen <= 4, mask is 16 bytes
		pn = pn<<8 | uint64(pnBytes[i])
	}

	// AAD is the packet header through the packet number, unprotected.
	aad := make([]byte, pnOffset+pnLen)
	copy(aad, dg[:pnOffset])
	aad[0] = firstByte
	copy(aad[pnOffset:], pnBytes)

	// Nonce = iv XOR left-padded packet number.
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i)) //nolint:gosec // one byte of pn at a time
	}

	ctStart := pnOffset + pnLen
	ctLen := int(length) - pnLen //nolint:gosec // length <= len(dg)
	if ctStart+ctLen > len(dg) || ctLen < 16 {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	pt, err := aead.Open(nil, nonce, dg[ctStart:ctStart+ctLen], aad)
	if err != nil {
		return nil, false
	}
	return pt, true
}

// cryptoFragment is one CRYPTO frame's stream offset and data.
type cryptoFragment struct {
	off  uint64
	data []byte
}

// cryptoFragments extracts the CRYPTO frames from a decrypted Initial payload
// (skipping PADDING/PING), without requiring contiguity — reassembly across
// datagrams is the sniffer's job. Stops at the first non-CRYPTO frame (e.g. ACK),
// which is fine: a client Initial's CRYPTO leads the payload.
func cryptoFragments(pt []byte) []cryptoFragment {
	var frags []cryptoFragment
	for i := 0; i < len(pt); {
		switch pt[i] {
		case 0x00, 0x01: // PADDING, PING
			i++
		case 0x06: // CRYPTO
			i++
			offset, n := readQUICVarint(pt[i:])
			if n == 0 {
				return frags
			}
			i += n
			ln64, n2 := readQUICVarint(pt[i:])
			if n2 == 0 || ln64 > uint64(len(pt)) { // bound before int(): a 2^62 varint must not wrap
				return frags
			}
			ln := int(ln64) //nolint:gosec // bounded by len(pt) above
			i += n2
			if i+ln > len(pt) {
				return frags
			}
			d := make([]byte, ln)
			copy(d, pt[i:i+ln])
			frags = append(frags, cryptoFragment{offset, d})
			i += ln
		default:
			return frags
		}
	}
	return frags
}

// quicClientHelloSNI parses a TLS ClientHello handshake message and returns the SNI
// from the server_name extension (RFC 6066). Tolerates a body truncated across
// packets as long as the SNI extension is present in what we have.
func quicClientHelloSNI(h []byte) (string, bool) {
	if len(h) < 4 || h[0] != 0x01 { // handshake type 1 = ClientHello
		return "", false
	}
	p := h[4:]       // skip type + 3-byte length
	if len(p) < 34 { // legacy_version(2) + random(32)
		return "", false
	}
	p = p[34:]
	if len(p) < 1 || len(p) < 1+int(p[0]) { // legacy_session_id
		return "", false
	}
	p = p[1+int(p[0]):]
	if len(p) < 2 { // cipher_suites
		return "", false
	}
	cs := int(p[0])<<8 | int(p[1])
	if len(p) < 2+cs {
		return "", false
	}
	p = p[2+cs:]
	if len(p) < 1 || len(p) < 1+int(p[0]) { // compression_methods
		return "", false
	}
	p = p[1+int(p[0]):]
	if len(p) < 2 { // extensions length
		return "", false
	}
	extLen := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if len(p) < extLen {
		extLen = len(p)
	}
	ext := p[:extLen]
	for len(ext) >= 4 {
		etype := int(ext[0])<<8 | int(ext[1])
		elen := int(ext[2])<<8 | int(ext[3])
		ext = ext[4:]
		if len(ext) < elen {
			return "", false
		}
		data := ext[:elen]
		ext = ext[elen:]
		if etype != 0x0000 { // server_name
			continue
		}
		if len(data) < 2 { // server_name_list length
			return "", false
		}
		listLen := int(data[0])<<8 | int(data[1])
		d := data[2:]
		if len(d) < listLen {
			return "", false
		}
		d = d[:listLen]
		for len(d) >= 3 {
			nameType := d[0]
			nameLen := int(d[1])<<8 | int(d[2])
			d = d[3:]
			if len(d) < nameLen {
				return "", false
			}
			if nameType == 0 { // host_name
				return string(d[:nameLen]), true
			}
			d = d[nameLen:]
		}
	}
	return "", false
}
