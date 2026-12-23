// Package mitm holds the platform-agnostic pieces of Greywatch's on-device TLS
// interception: generating/persisting the MITM CA and matching the per-host
// bypass list. It has no cgo or OS-specific dependencies so it is shared by
// every platform's network extension and is unit-testable without a build.
package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	// CACertFile / CAKeyFile are the CA's filenames in the app-group state dir.
	// The app reads CACertFile to install trust (the filename is mirrored in the
	// Swift MitmTrust helper — keep them in sync).
	CACertFile = "mitm-ca.crt"
	CAKeyFile  = "mitm-ca.key"
	// CommonName is the CA's subject CN. The app keys stale-CA cleanup on this
	// exact string (Swift MitmTrust.caCommonName) — keep them in sync.
	CommonName = "Greywatch MITM CA"
	// caValidity is the CA lifetime (long-lived; rotating means re-installing
	// trust on every machine).
	caValidity = 10 * 365 * 24 * time.Hour
)

// EnsureCA loads the on-device MITM CA from dir, generating and persisting a
// fresh ECDSA P-256 CA on first run. Returns the cert+key PEM the engine forges
// per-SNI leaves with. logf (nil-safe) receives operational messages.
//
// Consistency matters: the app installs trust for the cert, so silently minting
// a new CA invalidates that trust (and breaks every monitored TLS flow until the
// app re-syncs). So regeneration is explicit and logged, and when only the cert
// is missing we re-derive it from the surviving key — preserving the CA identity
// and any installed trust. Writes are atomic (temp + rename).
func EnsureCA(dir string, logf func(string, ...any)) (certPEM, keyPEM []byte, err error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	certPath := filepath.Join(dir, CACertFile)
	keyPath := filepath.Join(dir, CAKeyFile)

	certPEM, certErr := os.ReadFile(certPath) //nolint:gosec // fixed app-group state path, not user input
	keyPEM, keyErr := os.ReadFile(keyPath)    //nolint:gosec // fixed app-group state path, not user input

	certMissing := errors.Is(certErr, os.ErrNotExist)
	keyMissing := errors.Is(keyErr, os.ErrNotExist)

	switch {
	case certErr == nil && keyErr == nil:
		return certPEM, keyPEM, nil
	case certErr != nil && !certMissing:
		return nil, nil, fmt.Errorf("ca: read cert: %w", certErr)
	case keyErr != nil && !keyMissing:
		return nil, nil, fmt.Errorf("ca: read key: %w", keyErr)
	case certMissing && keyMissing:
		logf("mitm: no CA found; generating a new one")
	case certMissing && !keyMissing:
		// Key survived but the cert is gone — re-derive the cert from the key so
		// the CA identity (and any installed trust) is preserved.
		if rederived, rerr := caCertFromKeyPEM(keyPEM); rerr == nil {
			if werr := writeFileAtomic(certPath, rederived, 0o644); werr == nil {
				logf("mitm: CA cert was missing; re-derived it from the existing key (identity preserved)")
				return rederived, keyPEM, nil
			}
		}
		logf("mitm: CA cert missing and re-derive failed; minting a fresh CA — trust must re-sync")
	default:
		// Key missing; can't sign with half a CA. Loud on purpose — a silent
		// regen here previously caused a trusted-CA-vs-signing-CA mismatch.
		logf("mitm: CA key missing; minting a fresh CA — trust must re-sync")
	}

	certPEM, keyPEM, err = generateCA()
	if err != nil {
		return nil, nil, err
	}
	// Write the key first: if we crash between writes, the next run sees
	// "key present, cert missing" and re-derives, rather than re-minting.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, fmt.Errorf("ca: write key: %w", err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, nil, fmt.Errorf("ca: write cert: %w", err)
	}
	logf("mitm: generated new CA at %s", certPath)
	return certPEM, keyPEM, nil
}

// GenerateCA mints a fresh in-memory ECDSA P-256 CA (cert+key PEM) without
// touching disk. The host (app) persists the key in the keychain and the cert
// in the shared container, then hands both to the extension in memory — so the
// private key never lands in a world-readable file. See CACertFromKeyPEM to
// re-derive the cert from a surviving key.
func GenerateCA() (certPEM, keyPEM []byte, err error) {
	return generateCA()
}

// CACertFromKeyPEM re-derives the CA cert from an existing key PEM (preserving
// the CA's public key / identity). Exposed for the host to regenerate a lost
// cert file from the keychain-held key without minting a new CA.
func CACertFromKeyPEM(keyPEM []byte) (certPEM []byte, err error) {
	return caCertFromKeyPEM(keyPEM)
}

// writeFileAtomic writes data to a temp file with perm (forced regardless of
// umask) and renames it into place, so readers never see a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil { //nolint:gosec // fixed app-group state path, not user input
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// generateCA mints a self-signed ECDSA P-256 CA suitable for forging leaves.
func generateCA() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	certDER, err := caCertDER(key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// caCertFromKeyPEM re-derives the self-signed CA cert from an existing key PEM,
// preserving the CA's public key (and therefore its identity).
func caCertFromKeyPEM(keyPEM []byte) (certPEM []byte, err error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("ca: key PEM empty or malformed")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse key: %w", err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ca: key is not ECDSA")
	}
	certDER, err := caCertDER(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), nil
}

// caCertDER builds the self-signed CA certificate DER for key.
func caCertDER(key *ecdsa.PrivateKey) ([]byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: CommonName, Organization: []string{"Greywatch"}},
		// Backdate generously: greyproxy backdates forged leaves by their full
		// validity (~7d), so the CA must start earlier or leaves would predate
		// their issuer. 30 days covers that with margin.
		NotBefore:             time.Now().Add(-30 * 24 * time.Hour),
		NotAfter:              time.Now().Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign, // CRLSign: the CA can sign the CRL that forged leaves point at
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		MaxPathLenZero:        true,
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
}
