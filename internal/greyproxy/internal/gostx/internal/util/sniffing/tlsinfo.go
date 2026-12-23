package sniffing

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"net"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// A per-connection hook that receives the
// key exchange of the upstream handshake of an intercepted flow: the group
// the server picked, with the app's own offer from its ClientHello.

type tlsInfoKey struct{}

// TLSInfoHook receives the upstream handshake's key exchange.
type TLSInfoHook func(*endpointwire.TLSInfo)

// WithTLSInfoHook returns ctx carrying hook.
func WithTLSInfoHook(ctx context.Context, hook TLSInfoHook) context.Context {
	return context.WithValue(ctx, tlsInfoKey{}, hook)
}

func tlsInfoHook(ctx context.Context) TLSInfoHook {
	h, _ := ctx.Value(tlsInfoKey{}).(TLSInfoHook)
	return h
}

// tapUpstream wraps the upstream connection to read the server's handshake
// when ctx has a hook; else it returns cc and nil.
func tapUpstream(ctx context.Context, cc net.Conn) (net.Conn, *tlskex.TapConn) {
	if tlsInfoHook(ctx) == nil {
		return cc, nil
	}
	t := tlskex.NewTapConn(cc)
	return t, t
}

// reportTLSInfo hands the key exchange of a finished upstream handshake to
// the hook. helloHex is the app's ClientHello record (hex); mimicked tells
// whether the upstream handshake copied it (else crypto/tls offered its own
// groups); leaf is the server's certificate.
func reportTLSInfo(ctx context.Context, tap *tlskex.TapConn, helloHex string, mimicked bool, leaf *x509.Certificate) {
	h := tlsInfoHook(ctx)
	if h == nil || tap == nil {
		return
	}
	var c *tlskex.Client
	if raw, err := hex.DecodeString(helloHex); err == nil {
		c, _ = tlskex.ClientHelloRecords(raw)
	}
	leg := tlskex.LegMITM
	if !mimicked {
		leg = tlskex.LegMITMGo
	}
	s := tap.Server()
	if s != nil && leaf != nil {
		s.Cert = tlskex.CertInfo(leaf)
	}
	if in := tlskex.Info(c, s, leg); in != nil {
		h(in)
	}
}

// leafOf is the first peer certificate, or nil.
func leafOf(certs []*x509.Certificate) *x509.Certificate {
	if len(certs) == 0 {
		return nil
	}
	return certs[0]
}
