package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test mitm ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// The CA key must never end up as the leaf key. When it did, every intercepted
// handshake needed the CA's private key in-process, which rules out ever moving
// that key somewhere non-exportable (Secure Enclave, HSM).
func TestGenerateCertificateUsesFreshLeafKey(t *testing.T) {
	caCert, caKey := testCA(t)

	leaf, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}

	leafPub, ok := leaf.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("leaf public key is %T, want *ecdsa.PublicKey", leaf.Cert.PublicKey)
	}
	if leafPub.Equal(&caKey.PublicKey) {
		t.Error("leaf carries the CA's public key — CA key is back on the handshake path")
	}
	if !leaf.Key.Public().(*ecdsa.PublicKey).Equal(leafPub) {
		t.Error("returned leaf key does not match the leaf certificate's public key")
	}
}

// Two leaves for different names must not share a key.
func TestGenerateCertificateKeysAreDistinct(t *testing.T) {
	caCert, caKey := testCA(t)

	a, err := GenerateCertificate("a.example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateCertificate("b.example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if a.Key.Public().(*ecdsa.PublicKey).Equal(b.Key.Public().(*ecdsa.PublicKey)) {
		t.Error("two forged leaves share a key")
	}
}

// The leaf must still chain to the CA — that's the whole point of forging it.
func TestGenerateCertificateChainsToCA(t *testing.T) {
	caCert, caKey := testCA(t)

	leaf, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{
		DNSName: "example.com",
		Roots:   pool,
	}); err != nil {
		t.Fatalf("forged leaf does not verify against its CA: %v", err)
	}
}

func TestMemoryCertPoolRoundTrip(t *testing.T) {
	caCert, caKey := testCA(t)
	leaf, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}

	p := NewMemoryCertPool()
	if _, err := p.Get("example.com"); err == nil {
		t.Error("expected ErrCertNotFound on an empty pool")
	}
	p.Put("example.com", leaf)

	got, err := p.Get("example.com")
	if err != nil {
		t.Fatal(err)
	}
	// The key must survive the cache: without it the handshake has no way to
	// complete, since it is no longer the CA key.
	if got.Key == nil {
		t.Fatal("cached leaf lost its private key")
	}
	if !got.Key.Public().(*ecdsa.PublicKey).Equal(leaf.Key.Public().(*ecdsa.PublicKey)) {
		t.Error("cached leaf key differs from the stored one")
	}
}

func TestGenerateLeafCRLURL(t *testing.T) {
	caCert, caKey := testCA(t)
	plain, err := GenerateCertificate("example.com", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Cert.CRLDistributionPoints) != 0 || plain.Cert.Subject.Organization[0] != "GOST" {
		t.Fatalf("default leaf changed: crl=%v org=%v", plain.Cert.CRLDistributionPoints, plain.Cert.Subject.Organization)
	}
	const url = "http://127.0.0.1:44344/greywatch.crl"
	leaf, err := GenerateLeaf("example.com", LeafOptions{Organization: "Greywatch", CRLURL: url}, time.Hour, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := leaf.Cert.CRLDistributionPoints; len(got) != 1 || got[0] != url {
		t.Fatalf("CRL distribution points = %v", got)
	}
}
