package tls

import (
	"container/list"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostcore/logger"
)

const (
	VersionTLS10 = "VersionTLS10"
	VersionTLS11 = "VersionTLS11"
	VersionTLS12 = "VersionTLS12"
	VersionTLS13 = "VersionTLS13"
)

// Cipher suites from https://pkg.go.dev/crypto/tls#pkg-constants
const (
	// TLS 1.0 - 1.2 cipher suites.
	TLS_RSA_WITH_RC4_128_SHA                      = "TLS_RSA_WITH_RC4_128_SHA"
	TLS_RSA_WITH_3DES_EDE_CBC_SHA                 = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
	TLS_RSA_WITH_AES_128_CBC_SHA                  = "TLS_RSA_WITH_AES_128_CBC_SHA"
	TLS_RSA_WITH_AES_256_CBC_SHA                  = "TLS_RSA_WITH_AES_256_CBC_SHA"
	TLS_RSA_WITH_AES_128_CBC_SHA256               = "TLS_RSA_WITH_AES_128_CBC_SHA256"
	TLS_RSA_WITH_AES_128_GCM_SHA256               = "TLS_RSA_WITH_AES_128_GCM_SHA256"
	TLS_RSA_WITH_AES_256_GCM_SHA384               = "TLS_RSA_WITH_AES_256_GCM_SHA384"
	TLS_ECDHE_ECDSA_WITH_RC4_128_SHA              = "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"
	TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA          = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
	TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA          = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
	TLS_ECDHE_RSA_WITH_RC4_128_SHA                = "TLS_ECDHE_RSA_WITH_RC4_128_SHA"
	TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA           = "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
	TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA            = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
	TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA            = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
	TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256       = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
	TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256         = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256         = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256       = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384         = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384       = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256   = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"

	// TLS 1.3 cipher suites.
	TLS_AES_128_GCM_SHA256       = "TLS_AES_128_GCM_SHA256"
	TLS_AES_256_GCM_SHA384       = "TLS_AES_256_GCM_SHA384"
	TLS_CHACHA20_POLY1305_SHA256 = "TLS_CHACHA20_POLY1305_SHA256"

	// TLS_FALLBACK_SCSV isn't a standard cipher suite but an indicator
	// that the client is doing version fallback. See RFC 7507.
	TLS_FALLBACK_SCSV = "TLS_FALLBACK_SCSV"
)

var (
	cipherSuites = map[uint16]string{
		tls.TLS_RSA_WITH_RC4_128_SHA:                      TLS_RSA_WITH_RC4_128_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:                 TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA:                  TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA:                  TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA256:               TLS_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256:               TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384:               TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA:              TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:          TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:          TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:                TLS_ECDHE_RSA_WITH_RC4_128_SHA,
		tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:           TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:            TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:            TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:       TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:         TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:         TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:       TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:         TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:       TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:   TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,

		tls.TLS_AES_128_GCM_SHA256:       TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384:       TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256: TLS_CHACHA20_POLY1305_SHA256,
	}

	versions = map[uint16]string{
		tls.VersionSSL30: "sslv3",
		tls.VersionTLS10: "tls1.0",
		tls.VersionTLS11: "tls1.1",
		tls.VersionTLS12: "tls1.2",
		tls.VersionTLS13: "tls1.3",
	}
)

type CipherSuite uint16

func (cs CipherSuite) String() string {
	if v, ok := cipherSuites[uint16(cs)]; ok {
		return v
	}
	return strconv.Itoa(int(cs))
}

type Version uint16

func (ver Version) String() string {
	if v, ok := versions[uint16(ver)]; ok {
		return v
	}
	return strconv.Itoa(int(ver))
}

// LoadDefaultConfig loads the certificate from cert & key files and optional CA file.
func LoadDefaultConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}

	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	pool, err := loadCA(caFile)
	if err != nil {
		logger.Default().Debugf("load default CA(%s): %v", caFile, err)
	}
	if pool != nil {
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return cfg, nil
}

func loadCA(caFile string) (cp *x509.CertPool, err error) {
	if caFile == "" {
		return
	}
	cp = x509.NewCertPool()
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	if !cp.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("loadCA %s: AppendCertsFromPEM failed", caFile)
	}
	return
}

// Wrap a net.Conn into a client tls connection, performing any
// additional verification as needed.
//
// As of go 1.3, crypto/tls only supports either doing no certificate
// verification, or doing full verification including of the peer's
// DNS name. For consul, we want to validate that the certificate is
// signed by a known CA, but because consul doesn't use DNS names for
// node names, we don't verify the certificate DNS names. Since go 1.3
// no longer supports this mode of operation, we have to do it
// manually.
//
// This code is taken from consul:
// https://github.com/hashicorp/consul/blob/master/tlsutil/config.go
func WrapTLSClient(conn net.Conn, tlsConfig *tls.Config, timeout time.Duration) (net.Conn, error) {
	var err error
	var tlsConn *tls.Conn

	if timeout > 0 {
		conn.SetDeadline(time.Now().Add(timeout))
		defer conn.SetDeadline(time.Time{})
	}

	tlsConn = tls.Client(conn, tlsConfig)

	// Otherwise perform handshake, but don't verify the domain
	//
	// The following is lightly-modified from the doFullHandshake
	// method in https://golang.org/src/crypto/tls/handshake_client.go
	if err = tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return nil, err
	}

	// We can do this in `tls.Config.VerifyConnection`, which effective for
	// other TLS protocols such as WebSocket. See `route.go:parseChainNode`
	/*
		// If crypto/tls is doing verification, there's no need to do our own.
		if tlsConfig.InsecureSkipVerify == false {
			return tlsConn, nil
		}

		// Similarly if we use host's CA, we can do full handshake
		if tlsConfig.RootCAs == nil {
			return tlsConn, nil
		}

		opts := x509.VerifyOptions{
			Roots:         tlsConfig.RootCAs,
			CurrentTime:   time.Now(),
			DNSName:       "",
			Intermediates: x509.NewCertPool(),
		}

		certs := tlsConn.ConnectionState().PeerCertificates
		for i, cert := range certs {
			if i == 0 {
				continue
			}
			opts.Intermediates.AddCert(cert)
		}

		_, err = certs[0].Verify(opts)
		if err != nil {
			tlsConn.Close()
			return nil, err
		}
	*/

	return tlsConn, err
}

var ErrCertNotFound = errors.New("certificate not found")

// maxServerName is the longest DNS name (RFC 1035, 253 bytes in text form).
// maxLeafKey is the longest cache key: such a name with a port, in the
// bracketed IPv6 form ("[" + name + "]:65535").
const (
	maxServerName = 253
	maxLeafKey    = maxServerName + len("[]:65535")
)

var (
	errServerNameTooLong = errors.New("server name longer than 253 bytes")
	errBadPort           = errors.New("server name has a port that is not a port number")
)

// LeafCert is a forged leaf paired with the private key minted for it.
//
// The key is per-leaf and ephemeral. Earlier revisions reused the MITM CA's own
// keypair as the leaf keypair — the leaf carried the CA's public key and the
// handshake was completed with the CA's private key — which put the CA key on
// the TLS hot path of every intercepted connection. That is what makes it
// impossible to hold the CA key somewhere that can't hand out raw bytes (a
// Secure Enclave-backed key, an HSM), because such a key can sign but is far
// too slow to run per handshake. Keeping the leaf key separate means the CA key
// is touched exactly once per new SNI, to sign the leaf, and never again.
type LeafCert struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

type CertPool interface {
	Get(serverName string) (*LeafCert, error)
	Put(serverName string, leaf *LeafCert)
}

// The forged-leaf cache keeps at most maxLeaves leaves, the least recently
// used going first, each for at most leafTTL. The server name is the
// client's SNI, so a local process can ask for any number of names: about
// 5 KiB each, it grew without bound until the weekly expiry. 4096 leaves are about 21 MiB with keys of at most
// maxLeafKey bytes; a name pushed out is minted again
// when it comes back.
const (
	maxLeaves = 4096
	leafTTL   = 7 * 24 * time.Hour
)

type memoryCertPool struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	now   func() time.Time
	order *list.List // front: most recently used; values *leafEntry
	byKey map[string]*list.Element
}

type leafEntry struct {
	name    string
	leaf    *LeafCert
	expires time.Time
}

func NewMemoryCertPool() CertPool { return newMemoryCertPool(maxLeaves, leafTTL) }

func newMemoryCertPool(max int, ttl time.Duration) *memoryCertPool {
	return &memoryCertPool{max: max, ttl: ttl, now: time.Now, order: list.New(), byKey: map[string]*list.Element{}}
}

func (p *memoryCertPool) Get(serverName string) (*LeafCert, error) {
	if len(serverName) > maxLeafKey {
		return nil, ErrCertNotFound
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	el, ok := p.byKey[serverName]
	if !ok {
		return nil, ErrCertNotFound
	}
	e := el.Value.(*leafEntry)
	if !p.now().Before(e.expires) {
		p.removeLocked(el)
		return nil, ErrCertNotFound
	}
	p.order.MoveToFront(el)
	return e.leaf, nil
}

func (p *memoryCertPool) Put(serverName string, leaf *LeafCert) {
	// The key is the client's SNI as sent: a longer one is not a host name
	// (with a port at most), and would make each of the maxLeaves entries
	// as large as the client wants (12 KiB keys).
	if leaf == nil || len(serverName) > maxLeafKey {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	expires := p.now().Add(p.ttl)
	if el, ok := p.byKey[serverName]; ok {
		e := el.Value.(*leafEntry)
		e.leaf, e.expires = leaf, expires
		p.order.MoveToFront(el)
		return
	}
	for p.order.Len() >= p.max {
		p.removeLocked(p.order.Back())
	}
	p.byKey[serverName] = p.order.PushFront(&leafEntry{name: serverName, leaf: leaf, expires: expires})
}

func (p *memoryCertPool) removeLocked(el *list.Element) {
	delete(p.byKey, el.Value.(*leafEntry).name)
	p.order.Remove(el)
}

func (p *memoryCertPool) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.order.Len()
}

func GenerateCertificate(serverName string, validity time.Duration, caCert *x509.Certificate, caKey crypto.PrivateKey) (*LeafCert, error) {
	return GenerateCertificateWithOrg(serverName, "GOST", validity, caCert, caKey)
}

// GenerateCertificateWithOrg is GenerateCertificate with a caller-chosen leaf
// Organization. An empty organization omits the O field. Callers that don't
// want forged leaves to advertise the proxy set this.
func GenerateCertificateWithOrg(serverName, organization string, validity time.Duration, caCert *x509.Certificate, caKey crypto.PrivateKey) (*LeafCert, error) {
	return GenerateLeaf(serverName, LeafOptions{Organization: organization}, validity, caCert, caKey)
}

// LeafOptions customizes forged leaves.
type LeafOptions struct {
	// Organization is the leaf's O field; empty omits it.
	Organization string
	// CRLURL, when set, is put on the leaf as its CRL distribution point.
	// Clients that hard-fail revocation reject a leaf with no revocation
	// URL; pointing it at a local endpoint serving an empty CRL signed by
	// the CA satisfies them.
	CRLURL string
}

// GenerateLeaf forges a leaf for serverName signed by the CA.
func GenerateLeaf(serverName string, opts LeafOptions, validity time.Duration, caCert *x509.Certificate, caKey crypto.PrivateKey) (*LeafCert, error) {
	organization := opts.Organization
	if host, port, err := net.SplitHostPort(serverName); err == nil && host != "" {
		// A port must be one ("a.example:<12 KiB>" passed
		// the name check below and was cached under its full length).
		if n, perr := strconv.ParseUint(port, 10, 16); perr != nil || n == 0 {
			return nil, errBadPort
		}
		serverName = host
	}
	// A DNS name is at most 253 bytes; a longer SNI is not a host (F10).
	if len(serverName) > maxServerName {
		return nil, errServerNameTooLong
	}

	sigAlg := sigAlgorithm(caKey)

	subject := pkix.Name{}
	if organization != "" {
		subject.Organization = []string{organization}
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(time.Now().UnixNano() / 100000),
		Subject:            subject,
		NotBefore:          time.Now().Add(-validity),
		NotAfter:           time.Now().Add(validity),
		SignatureAlgorithm: sigAlg,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if opts.CRLURL != "" {
		tmpl.CRLDistributionPoints = []string{opts.CRLURL}
	}

	if ip := net.ParseIP(serverName); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.Subject.CommonName = serverName
		tmpl.DNSNames = []string{serverName}
	}

	if _, ok := caKey.(privateKey); !ok {
		return nil, errors.New("invalid private key type")
	}

	// Fresh per-leaf key. P-256 to match the CA and because it is the cheapest
	// curve to generate — this runs once per new SNI, and the result is cached.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	raw, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	return &LeafCert{Cert: cert, Key: leafKey}, nil
}

// sigAlgorithm returns the appropriate x509.SignatureAlgorithm for the given private key.
func sigAlgorithm(key crypto.PrivateKey) x509.SignatureAlgorithm {
	switch key.(type) {
	case *ecdsa.PrivateKey:
		return x509.ECDSAWithSHA256
	case ed25519.PrivateKey:
		return x509.PureEd25519
	default:
		return x509.SHA256WithRSA
	}
}

// https://pkg.go.dev/crypto#PrivateKey
type privateKey interface {
	Public() crypto.PublicKey
	Equal(x crypto.PrivateKey) bool
}
