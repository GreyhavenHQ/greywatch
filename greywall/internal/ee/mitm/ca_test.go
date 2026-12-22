package mitm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func parseCACert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("cert PEM did not decode")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// EnsureCA generates a valid CA on first call and loads the same one after.
func TestEnsureCAGenerateThenLoad(t *testing.T) {
	dir := t.TempDir()

	cert1, key1, err := EnsureCA(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert1) == 0 || len(key1) == 0 {
		t.Fatal("empty CA material")
	}

	ca := parseCACert(t, cert1)
	if !ca.IsCA {
		t.Error("generated cert is not a CA")
	}
	if ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA lacks CertSign key usage")
	}

	keyInfo, err := os.Stat(filepath.Join(dir, CAKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm()&0o077 != 0 {
		t.Errorf("key perm = %o, want owner-only", keyInfo.Mode().Perm())
	}
	certInfo, err := os.Stat(filepath.Join(dir, CACertFile))
	if err != nil {
		t.Fatal(err)
	}
	if certInfo.Mode().Perm()&0o004 == 0 {
		t.Errorf("cert perm = %o, want world-readable", certInfo.Mode().Perm())
	}

	cert2, key2, err := EnsureCA(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert1, cert2) || !bytes.Equal(key1, key2) {
		t.Fatal("EnsureCA regenerated instead of loading the existing CA")
	}
}

// When only the cert is missing, EnsureCA re-derives it from the surviving key,
// preserving the CA identity (same public key) so installed trust still matches.
func TestEnsureCARederivesCertWhenCertMissing(t *testing.T) {
	dir := t.TempDir()
	cert1, key1, err := EnsureCA(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ca1 := parseCACert(t, cert1)

	if err := os.Remove(filepath.Join(dir, CACertFile)); err != nil {
		t.Fatal(err)
	}

	cert2, key2, err := EnsureCA(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("key changed; identity not preserved")
	}
	ca2 := parseCACert(t, cert2)
	pub1, ok := ca1.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("ca1 key not ECDSA")
	}
	if !pub1.Equal(ca2.PublicKey) {
		t.Fatal("re-derived cert has a different public key (identity not preserved)")
	}
}

// GenerateCA mints a valid in-memory CA; CACertFromKeyPEM re-derives a cert that
// preserves the CA's public key (identity) without touching disk.
func TestGenerateCAAndRederive(t *testing.T) {
	certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}

	cert := parseCACert(t, certPEM)
	if !cert.IsCA {
		t.Fatal("generated cert is not a CA")
	}
	if cert.Subject.CommonName != CommonName {
		t.Fatalf("CN = %q, want %q", cert.Subject.CommonName, CommonName)
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("CA cert lacks KeyUsageCertSign")
	}

	// The key parses as ECDSA and matches the cert's public key.
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("key PEM did not decode")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("key is %T, want *ecdsa.PrivateKey", k)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("generated cert's public key does not match the key")
	}

	// Re-deriving from the key yields a fresh cert (new serial) with the SAME
	// public key — so installed trust survives a lost cert file.
	rederivedPEM, err := CACertFromKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	rederived := parseCACert(t, rederivedPEM)
	if !key.PublicKey.Equal(rederived.PublicKey) {
		t.Fatal("re-derived cert changed the CA public key (identity not preserved)")
	}
	if rederived.SerialNumber.Cmp(cert.SerialNumber) == 0 {
		t.Fatal("re-derived cert reused the serial number (expected a fresh one)")
	}
	if bytes.Equal(rederivedPEM, certPEM) {
		t.Fatal("re-derived cert PEM is byte-identical (expected a fresh cert)")
	}
}
