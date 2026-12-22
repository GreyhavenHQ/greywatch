package deviceca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityAndConstraints(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(t.TempDir(), "machine-id")
	writeID := func(value string) {
		t.Helper()
		if err := os.WriteFile(id, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeID("0123456789abcdef0123456789abcdef")
	cert, key, err := Ensure(dir, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.MaxPathLenZero || len(ca.ExtKeyUsage) != 1 || ca.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("CA constraints missing")
	}
	_, same, err := Ensure(dir, id, nil)
	if err != nil || !bytes.Equal(key, same) {
		t.Fatalf("same machine changed CA: %v", err)
	}
	writeID("abcdef0123456789abcdef0123456789")
	_, next, err := Ensure(dir, id, nil)
	if err != nil || bytes.Equal(key, next) {
		t.Fatalf("machine change did not rotate CA: %v", err)
	}
}
