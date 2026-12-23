// Package tlskex reads the key exchange of a TLS connection from its
// handshake bytes: the groups the client offered and the
// group the server picked, the version, the cipher suite and, when it is not
// encrypted (TLS 1.2), the server's leaf certificate. It never decrypts and
// never changes the bytes; every length is checked, and a parse error gives
// no result, never a failed connection.
//
// It is shared by the macOS core, the other agents' capture (passthrough
// TCP), the QUIC sniffer and the MITM upstream handshake.
package tlskex

import (
	"fmt"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Postures (endpointwire.TLSInfo.Posture).
const (
	PosturePQ        = "pq"        // a post-quantum group was picked
	PostureClassical = "classical" // TLS 1.3 with a classical group
	PostureLegacy    = "legacy"    // TLS 1.2 or lower: no post-quantum group exists
	PostureResumed   = "resumed"   // TLS 1.3 psk_ke: no new key exchange
	PostureUnknown   = "unknown"   // the server's choice was not seen
)

// Legs (endpointwire.TLSInfo.Leg).
const (
	LegPassthrough = "passthrough"
	LegMITM        = "mitm"
	LegMITMGo      = "mitm_go"
)

// TLS versions.
const (
	VersionTLS10 = 0x0301
	VersionTLS11 = 0x0302
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304
)

// Group codes (IANA TLS Supported Groups).
const (
	GroupSecp256r1          = 0x0017
	GroupSecp384r1          = 0x0018
	GroupSecp521r1          = 0x0019
	GroupX25519             = 0x001D
	GroupX448               = 0x001E
	GroupMLKEM512           = 0x0200
	GroupMLKEM768           = 0x0201
	GroupMLKEM1024          = 0x0202
	GroupSecP256r1MLKEM768  = 0x11EB
	GroupX25519MLKEM768     = 0x11EC
	GroupSecP384r1MLKEM1024 = 0x11ED
	GroupX25519Kyber768D00  = 0x6399 // pre-standard drafts (deprecated)
	GroupP256Kyber768D00    = 0x639A
)

var groupNames = map[uint16]string{
	GroupSecp256r1:          "secp256r1",
	GroupSecp384r1:          "secp384r1",
	GroupSecp521r1:          "secp521r1",
	GroupX25519:             "x25519",
	GroupX448:               "x448",
	0x0100:                  "ffdhe2048",
	0x0101:                  "ffdhe3072",
	0x0102:                  "ffdhe4096",
	0x0103:                  "ffdhe6144",
	0x0104:                  "ffdhe8192",
	GroupMLKEM512:           "MLKEM512",
	GroupMLKEM768:           "MLKEM768",
	GroupMLKEM1024:          "MLKEM1024",
	GroupSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	GroupX25519MLKEM768:     "X25519MLKEM768",
	GroupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	GroupX25519Kyber768D00:  "X25519Kyber768Draft00",
	GroupP256Kyber768D00:    "SecP256r1Kyber768Draft00",
	0x001A:                  "brainpoolP256r1",
	0x001B:                  "brainpoolP384r1",
	0x001C:                  "brainpoolP512r1",
}

// IsGREASE reports a GREASE value (RFC 8701): 0x?A?A with both bytes equal.
func IsGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// GroupName is the group's IANA name, or its code in hex.
func GroupName(g uint16) string {
	if n, ok := groupNames[g]; ok {
		return n
	}
	if IsGREASE(g) {
		return "GREASE"
	}
	return fmt.Sprintf("0x%04X", g)
}

// IsPQ reports a post-quantum group: a hybrid or pure ML-KEM group, or the
// Kyber drafts (counted as post-quantum, marked draft).
func IsPQ(g uint16) bool {
	switch g {
	case GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024,
		GroupSecP256r1MLKEM768, GroupX25519MLKEM768, GroupSecP384r1MLKEM1024,
		GroupX25519Kyber768D00, GroupP256Kyber768D00:
		return true
	}
	return false
}

// IsDraft reports the pre-standard Kyber draft group.
func IsDraft(g uint16) bool { return g == GroupX25519Kyber768D00 || g == GroupP256Kyber768D00 }

// VersionName is "TLS 1.3" etc., or the code in hex.
func VersionName(v uint16) string {
	switch v {
	case VersionTLS13:
		return "TLS 1.3"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS10:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04X", v)
}

// Posture is the post-quantum posture of a connection from the server's
// choice (s may be nil: not seen).
func Posture(s *Server) string {
	switch {
	case s == nil || s.Version == 0:
		return PostureUnknown
	case s.Version < VersionTLS13:
		return PostureLegacy
	case s.Group == 0 && s.PSK:
		return PostureResumed
	case s.Group == 0:
		return PostureUnknown
	case IsPQ(s.Group):
		return PosturePQ
	}
	return PostureClassical
}

// Info builds the wire record from the client's hello (nil: not seen) and the
// server's (nil: not seen). It returns nil when neither was seen.
func Info(c *Client, s *Server, leg string) *endpointwire.TLSInfo {
	if c == nil && s == nil {
		return nil
	}
	in := &endpointwire.TLSInfo{Posture: Posture(s), Leg: leg}
	if c != nil {
		in.Offered = c.Groups
		in.KeyShares = c.KeyShares
		in.ClientMax = c.MaxVersion
		in.ALPN = c.ALPN
		in.ECH = c.ECH
		in.EarlyData = c.EarlyData
	}
	if s != nil {
		in.Version, in.Group, in.Cipher = s.Version, s.Group, s.Cipher
		in.HRR, in.PSK = s.HRR, s.PSK
		in.Cert = s.Cert
	}
	return in
}

// OffersPQ reports whether a list of offered groups has a post-quantum one.
func OffersPQ(groups []uint16) bool {
	for _, g := range groups {
		if IsPQ(g) {
			return true
		}
	}
	return false
}

// Summary is the one-line text of a connection's key exchange, for flags:
// "TLS 1.3, x25519 (not post-quantum)".
func Summary(in *endpointwire.TLSInfo) string {
	if in == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(VersionName(in.Version))
	if in.Group != 0 {
		if b.Len() > 0 {
			b.WriteString(", ")
		}
		b.WriteString(GroupName(in.Group))
	}
	switch in.Posture {
	case PosturePQ:
		if IsDraft(in.Group) {
			b.WriteString(" (post-quantum, draft)")
		} else {
			b.WriteString(" (post-quantum)")
		}
	case PostureClassical, PostureLegacy:
		b.WriteString(" (not post-quantum)")
	case PostureResumed:
		b.WriteString(" (resumed, no new key exchange)")
	default:
		b.WriteString(" (unknown)")
	}
	return strings.TrimPrefix(b.String(), " ")
}

// Cause explains a connection that is not post-quantum, from the client's
// offer and the server's choice ("Cause"). "" for pq and unknown.
func Cause(in *endpointwire.TLSInfo) string {
	if in == nil {
		return ""
	}
	switch in.Posture {
	case PostureLegacy:
		if in.ClientMax != 0 && in.ClientMax < VersionTLS13 {
			return "The app offered no TLS 1.3, so no post-quantum key exchange was possible."
		}
		return "The server uses TLS 1.2 or older, which has no post-quantum key exchange."
	case PostureClassical:
		offered := OffersPQ(in.Offered)
		if in.Leg == LegMITMGo {
			return "The server does not support a post-quantum key exchange (Greywatch's own handshake offered one)."
		}
		switch {
		case !offered:
			return "The app did not offer a post-quantum key exchange. Its TLS library may be old, or the app turned it off."
		case in.HRR:
			return "The server asked the client to use a classical group."
		default:
			return "The server does not support a post-quantum key exchange, or chose not to use it."
		}
	case PostureResumed:
		return "The connection resumed an earlier session without a new key exchange; the earlier connection's key exchange applies."
	}
	return ""
}
